# Contributing

A change is easier to review when the tests have already been run. Run
`make check` before sending one. It runs lint, the vulnerability scan, the
unit tests, the deterministic simulation and the end to end suites. The
Linux suites run in a container, so Docker is the only extra requirement.
A change to the operator page in `ui/` is tried with `npm run dev` there,
and the result of `make ui` is committed with it.

Rules the project keeps.

- A feature is not done until a test drives the real binary (see `e2e/`).
- Keep it simple. Do not add configuration or code for a case nobody has.
- Claims in the documentation must be backed by a test or a reference.
- Comments and documents use plain sentences, with commas and full stops.
- New files carry the SPDX line `AGPL-3.0-or-later`.

By sending a change you agree that it is licensed under the AGPL v3 or later,
like the rest of the project, and that the copyright notice in COPYRIGHT
stays on it. Your own copyright in what you wrote stays yours. The license
is what lets the project keep it.
