# Maintainers

| Who | Role | Access |
|---|---|---|
| [@BulzN](https://github.com/BulzN) | Maintainer, security contact | Administrator of the repository, its settings, its releases and the container package. The only account with any write access |

The project is one repository, <https://github.com/BulzN/gslbd>. No other
repository is part of a release.

## Roles

- **Contributor.** Anyone. Opens issues and pull requests. Has no write access.
- **Collaborator.** Reviews and merges pull requests, and sorts issues. Cannot
  change settings. There is none now.
- **Maintainer.** Everything a collaborator does. Also decides what goes in, makes releases,
  answers security reports within the time [SECURITY.md](SECURITY.md) promises,
  and keeps the settings below.

## Before anyone gets more access

The maintainer checks these, and writes down in an issue that they were checked and what
access was given.

1. The person has had several changes of substance merged, over at least three months.
2. The account is plausibly theirs: a history on GitHub, or someone the maintainer
   knows who vouches for them. What they do elsewhere under that name fits.
3. The account has two-factor authentication.
4. They get the lowest role that is enough for the task. Administrator rights are given
   only to share the duties of a maintainer.

Access that was not used for six months is removed, and so is that of anyone who leaves.

## Settings that must stay

- `main` cannot be deleted or force-pushed. Changes arrive by pull request, and only
  with green checks.
- Workflow tokens are read-only unless a job asks for more.
- Secret scanning, push protection and private vulnerability reporting are on.

## What one maintainer cannot give

Nobody else approves the maintainer's changes, and nobody else can make a release. If you need
either, take that into account before you depend on this project. A second
maintainer would be welcome.
