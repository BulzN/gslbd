package xdpfilter

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The packet corpus. testdata/corpus.py builds the packets with scapy and
// states, for each one, the verdict and the counter that must move. The
// expectations were written from docs/xdp.md and the RFCs, not from the
// program, so a case where the two disagree is a bug in one of them.
//
// The generated file, testdata/corpus.jsonl, is committed. TestScapyCorpus
// runs it on any machine that can load the program. TestScapyCorpusIsCurrent
// runs the script again and compares, and skips, saying so, where scapy is not
// installed. Regenerate with: make corpus

const corpusFile = "testdata/corpus.jsonl"

type corpusMeta struct {
	Meta struct {
		Corpus   int                      `json:"corpus"`
		Scapy    string                   `json:"scapy"`
		Now      int64                    `json:"now"`
		Secret   string                   `json:"secret"`
		Prev     string                   `json:"prev"`
		Profiles map[string]corpusProfile `json:"profiles"`
	} `json:"meta"`
}

type corpusProfile struct {
	Cookies bool     `json:"cookies"`
	QPS     float64  `json:"qps"`
	Ports   []uint16 `json:"ports"`
	Prev    bool     `json:"prev"`
	Exempt  []string `json:"exempt"`
}

type corpusCase struct {
	Group   string `json:"group"`
	Name    string `json:"name"`
	Mode    string `json:"mode"`
	Profile string `json:"profile"`
	Hex     string `json:"hex"`
	Verdict string `json:"verdict"`
	Stat    string `json:"stat"`
	Repeat  int    `json:"repeat"`
	Total   *struct {
		Pass  int            `json:"pass"`
		Drop  int            `json:"drop"`
		Stats map[string]int `json:"stats"`
	} `json:"total"`
	Note string `json:"note"`
}

var statIndex = map[string]int{
	"pass":            StatPass,
	"drop_rate":       StatDropRate,
	"drop_invalid":    StatDropInvalid,
	"exempt":          StatExempt,
	"pass_cookie":     StatPassCookie,
	"drop_unverified": StatDropUnverified,
}

func readCorpus(t *testing.T) (corpusMeta, []corpusCase) {
	t.Helper()
	fh, err := os.Open(corpusFile)
	if err != nil {
		t.Fatalf("%v (regenerate with: make corpus)", err)
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var meta corpusMeta
	var cases []corpusCase
	for n := 0; sc.Scan(); n++ {
		if n == 0 {
			if err := json.Unmarshal(sc.Bytes(), &meta); err != nil || meta.Meta.Corpus != 1 {
				t.Fatalf("corpus header: %v", err)
			}
			continue
		}
		var c corpusCase
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			t.Fatalf("corpus line %d: %v", n+1, err)
		}
		cases = append(cases, c)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 300 {
		t.Fatalf("only %d cases in the corpus", len(cases))
	}
	return meta, cases
}

func (m corpusMeta) config(t *testing.T, name, mode string) Config {
	t.Helper()
	p, ok := m.Meta.Profiles[name]
	if !ok {
		t.Fatalf("unknown profile %q", name)
	}
	secret, err := hex.DecodeString(m.Meta.Secret)
	if err != nil || len(secret) != 16 {
		t.Fatalf("secret: %v", err)
	}
	c := Config{
		Cookies:          p.Cookies,
		QueriesPerSecond: p.QPS,
		Burst:            time.Second,
		V4Bits:           24,
		V6Bits:           56,
		Ports:            p.Ports,
		L3:               mode == "l3",
		HasPrev:          p.Prev,
		WallClock:        func() time.Time { return time.Unix(m.Meta.Now, 0) },
	}
	copy(c.Secret[:], secret)
	if p.Prev {
		prev, err := hex.DecodeString(m.Meta.Prev)
		if err != nil || len(prev) != 16 {
			t.Fatalf("previous secret: %v", err)
		}
		copy(c.PrevSecret[:], prev)
	}
	for _, e := range p.Exempt {
		c.Exempt = append(c.Exempt, netip.MustParsePrefix(e))
	}
	return c
}

// TestScapyCorpus runs every packet of the corpus through the program, in
// the link mode it was written for, and checks the verdict and that exactly
// the expected counter moved, once for each packet sent.
func TestScapyCorpus(t *testing.T) {
	meta, cases := readCorpus(t)
	// One filter per profile and link mode, loaded here so that it outlives
	// the subtests. Their counters are told apart by what moved.
	filters := map[string]*Filter{}
	for _, c := range cases {
		key := c.Profile + "/" + c.Mode
		if c.Repeat <= 1 && filters[key] == nil {
			filters[key] = load(t, meta.config(t, c.Profile, c.Mode))
		}
	}
	counts := map[string]int{}
	for _, c := range cases {
		c := c
		t.Run(c.Group+"/"+c.Mode+"/"+c.Name, func(t *testing.T) {
			pkt, err := hex.DecodeString(c.Hex)
			if err != nil {
				t.Fatal(err)
			}
			var f *Filter
			if c.Repeat > 1 {
				f = load(t, meta.config(t, c.Profile, c.Mode)) // a flood starts from an empty table
			} else {
				f = filters[c.Profile+"/"+c.Mode]
			}
			before := f.Stats()
			pass, drop := 0, 0
			for range max(c.Repeat, 1) {
				v, err := f.Run(pkt)
				if err != nil {
					t.Fatalf("BPF_PROG_TEST_RUN: %v", err)
				}
				switch v {
				case XDPPass:
					pass++
				case XDPDrop:
					drop++
				default:
					t.Fatalf("verdict %d", v)
				}
			}
			after := f.Stats()
			var moved [len(statNames)]uint64
			for i := range moved {
				moved[i] = after[i] - before[i]
			}

			var want [len(statNames)]uint64
			wantPass, wantDrop := 0, 0
			if c.Total != nil {
				wantPass, wantDrop = c.Total.Pass, c.Total.Drop
				for name, n := range c.Total.Stats {
					want[statIndex[name]] = uint64(n)
				}
			} else {
				if c.Verdict == "pass" {
					wantPass = 1
				} else {
					wantDrop = 1
				}
				if c.Stat != "none" {
					i, ok := statIndex[c.Stat]
					if !ok {
						t.Fatalf("unknown counter %q in the corpus", c.Stat)
					}
					want[i] = 1
				}
			}
			if pass != wantPass || drop != wantDrop {
				t.Errorf("verdicts: %d pass, %d drop, want %d pass, %d drop (%s)", pass, drop, wantPass, wantDrop, c.Note)
			}
			if moved != want {
				t.Errorf("counters moved %v, want %v, in the order %v (%s)", moved, want, statNames, c.Note)
			}
			if !t.Failed() {
				counts[c.Group]++
			}
		})
	}
	var total int
	for _, n := range counts {
		total += n
	}
	t.Logf("%d of %d corpus cases agree with the program, in %d groups", total, len(cases), len(counts))
}

// TestScapyCorpusIsCurrent runs the generator and compares its output with the
// committed corpus, so the committed file cannot drift from the script.
func TestScapyCorpusIsCurrent(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("python3 is not installed, so the corpus script cannot be run, and the committed corpus is not checked for being current (it still runs in TestScapyCorpus): %v", err)
	}
	script, err := filepath.Abs("testdata/corpus.py")
	if err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	cmd := exec.Command(py, "-I", script)
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 3 {
			t.Skipf("scapy is not installed, so the corpus is not regenerated and the committed one is not checked for being current (it still runs in TestScapyCorpus): %s", stderr.String())
		}
		t.Fatalf("%s: %v\n%s", script, err, stderr.String())
	}
	want, err := os.ReadFile(corpusFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("%s is not what %s writes now (scapy or the script changed). Regenerate it with: make corpus", corpusFile, script)
	}
}
