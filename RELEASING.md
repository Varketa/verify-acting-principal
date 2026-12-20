# Releasing

Both packages are published by [.github/workflows/release.yml](.github/workflows/release.yml), from a signed tag
on `main`. No person and no repository secret holds a publish token. npm and PyPI each trust that one workflow
through OIDC (trusted publishing).

The on-behalf client kit, `@varketa/mcp-on-behalf`, is released on its own: see the last section.

## Cutting a release

1. In a pull request:
   - set the version in `js/package.json` and `python/pyproject.toml`;
   - run `npm install --package-lock-only` in `js/`;
   - update EVOLUTION.md's rows, except `Recorded release` (step 4).

   The `package` job in [test.yml](.github/workflows/test.yml) is the release's dry run. It runs
   `release/preflight.sh` and `release/build.sh`, and publishes nothing:
   - the preflight checks that the versions agree, that the claim set the release names (`varketa.vectors` in
     `js/package.json`) is in `claimSetVersions` with its vectors present, and that each package's `LICENSE` and
     `README.md` are the root's;
   - the build builds both packages (setuptools pinned by `release/build-constraints.txt`) and checks their contents.
2. Merge it. Tag the merge commit with a signed, annotated tag and push the tag:

   ```bash
   git tag -s vX.Y.Z <merge commit> -m "X.Y.Z"
   ```

   ```bash
   git push origin vX.Y.Z
   ```

3. The workflow runs:
   - `preflight`: `release/verify-tag.sh` (the tag is `vX.Y.Z`, annotated, signed with a signature GitHub verifies,
     and on `main`), then the preflight against the tag's version;
   - `test`: the test workflow on the tagged commit;
   - `build`: one build, uploaded as the run's `release-X.Y.Z` artifact;
   - `publish-npm` and `publish-pypi`: each in its own environment, from that artifact. A version a registry already
     holds is not published again, and `publish-npm` stops when it cannot tell whether npm holds the version;
   - `read-back`: `release/read-back.sh`, which requires each registry to serve exactly the artifact's bytes (npm's
     `dist.integrity`, and PyPI's file names and sha256s);
   - `notes`: the GitHub release for the tag. Its notes name the accepted claim-set versions, the vector set with its
     digest (`release/vectors-digest.sh`) and git tree, and `SHA256SUMS`; the artifacts are attached.
4. Once `notes` has published the release, set EVOLUTION.md's `Recorded release` row to its version, link and
   publish date, in a pull request.

A failed job can be re-run. A re-run publishes nothing twice, and `read-back` judges what the registries hold.

## The vectors

Each set agents still generates (`v4` to `v6`) is agents' files byte for byte, and `release/vectors-digest.sh` digests
those bytes; `v3` is kept as it was cut. Take a set by copying agents' files, never by re-encoding them: agents' generator (`vectorJSON`, agents#4248) writes every Unicode
format character (category Cf, U+FEFF among them) as a lowercase `\uXXXX` escape, and one above U+FFFF as its
surrogate pair, where a JSON encoder writes the raw character. `js/test/vectors.test.ts` refuses a raw Cf character or
an uppercase escape in any vector file.

## Owner setup, once

1. **Signing.** The person who tags adds their signing key (GPG or SSH) to their GitHub account, so GitHub verifies
   the tag.
2. **Tag ruleset.** Add a repository ruleset on tags matching `v*`: only maintainers may create them, and no one may
   update or delete them.
3. **Environments.** Create the `npm` and `pypi` environments under Settings → Environments, each with a deployment
   rule that allows tags `v*` and nothing else.
4. **PyPI.** Add a pending trusted publisher (pypi.org → Your account → Publishing):
   - project `varketa-verify-acting-principal`;
   - owner `Varketa`;
   - repository `verify-acting-principal`;
   - workflow `release.yml`;
   - environment `pypi`.

   The first tagged run creates the project.
5. **npm.** Create or confirm the `@varketa` organization on npmjs.com, with publish rights for the account that
   bootstraps (below). A trusted publisher is added from the package's settings page on npmjs.com. If the package does not
   exist yet, publish the first version once by hand from the workflow's own artifact:
   1. Push the first tag. `publish-npm` fails, `read-back` waits on it, and `publish-pypi` still publishes.
   2. Find that run's id, then download its artifact (with `X.Y.Z` the tag's version):

      ```bash
      gh run list --repo Varketa/verify-acting-principal --workflow release.yml --limit 1
      ```

      ```bash
      gh run download <run id> --repo Varketa/verify-acting-principal --name release-X.Y.Z --dir release-X.Y.Z
      ```

   3. Sign in as an account that may publish to `@varketa`, then publish the artifact's tarball, with that account's
      2FA code. There is no `--provenance` here: npm signs provenance only inside the workflow.

      ```bash
      npm login
      ```

      ```bash
      npm publish release-X.Y.Z/npm/varketa-verify-acting-principal-X.Y.Z.tgz --access public --otp <2FA code>
      ```

   4. On the package's settings page, add the trusted publisher: GitHub Actions, organization `Varketa`, repository
      `verify-acting-principal`, workflow `release.yml`, environment `npm`. Then set publishing access to require
      two-factor authentication and disallow tokens.
   5. Re-run the failed jobs. `publish-npm` finds the version already published, and `read-back` checks it is the
      artifact's tarball:

      ```bash
      gh run rerun <run id> --repo Varketa/verify-acting-principal --failed
      ```

   That first version carries no npm provenance. Every later one does.

## The on-behalf client kit

`@varketa/mcp-on-behalf` (`on-behalf/`) has its own workflow, `.github/workflows/on-behalf-release.yml`, and its own
tags, `v-on-behalf-X.Y.Z`; `release.yml` ignores them. Its steps mirror the ones above with the scripts in
`on-behalf/release/`, and the `on-behalf-package` job of `.github/workflows/on-behalf-test.yml` is its dry run. Its
preflight refuses a release while the fixture set `on-behalf/js/package.json` names is provisional.

Before its first release, the owner adds an npm trusted publisher for `@varketa/mcp-on-behalf` naming workflow
`on-behalf-release.yml` and environment `npm`, bootstrapping the first version by hand as in Owner setup step 5,
from the run's `on-behalf-release-X.Y.Z` artifact. The tag ruleset and the `npm` environment's `v*` rule already
cover its tags.
