# Key of the versions

For the person who publishes LifecycleGuard. An installation only accepts a version whose tag is signed with this key: whoever takes the GitHub account cannot make it
install something else. This does not protect a first installation, which takes the key with the code: compare its fingerprint with the one published somewhere else. The public part is in `deploy/release-keys`, delivered with each version. **The private part is never in the repository, in the CI, in a message or on a server.**

## Create it, once

On your own computer, with OpenSSH 8.2 and git 2.34, or later:

```sh
ssh-keygen -t ed25519 -C "LifecycleGuard releases" -f ~/.ssh/lifecycleguard-release
```

Choose a long passphrase: without it, the file alone would be enough to sign. Then add the public part to the repository, with a normal pull request:

```sh
echo "releases namespaces=\"git\" $(cat ~/.ssh/lifecycleguard-release.pub)" >> deploy/release-keys
ssh-keygen -lf ~/.ssh/lifecycleguard-release.pub      # its fingerprint: publish it in the README, and in a place that does not depend on GitHub
```

## Save it

Two copies of `~/.ssh/lifecycleguard-release`, in two different places that are not connected to a network: for example two encrypted USB keys, or one of them and a password manager. Keep the passphrase apart from them.
Then try one: copy the file on another computer, and run `ssh-keygen -y -f <copy>`. It asks for the passphrase, and must display the public part that is in `deploy/release-keys`.

## Sign a version

On the commit of `main` that the CI has checked completely, with the number of the version already in `pyproject.toml`:

```sh
git -c gpg.format=ssh -c user.signingkey=~/.ssh/lifecycleguard-release.pub tag -s -m "v1.2.0" v1.2.0
deploy/update.sh --verify v1.2.0      # what the installations will check
git push origin v1.2.0
```

A tag that was pushed never moves: the same version would not be the same code everywhere. Correct a mistake with a new version.

## Replace it

**Planned**, when you still have the key. The installations compare a version with the keys of the version that they already have, so it takes two versions:

1. Create the new key, and add its line to `deploy/release-keys`, beside the former one.
2. Publish a version signed with the **former** key. It brings the new one.
3. Remove the line of the former key, and sign the next versions with the **new** key.

An installation that skips the version of step 2 refuses the next ones: it installs the one of step 2 first, by its name.

**The private part was stolen, or could have been**: the thief can sign a version that the installations accept, if it can also publish it. Quickly:

1. Remove from GitHub every tag that you did not make, and secure the account. The installations forget it the next time that they read the versions.
2. Write an advisory on the page of the project: no update before the key is replaced by hand.
3. Create another key, replace the line in `deploy/release-keys`, and publish a version signed with it.
4. Each installation replaces the key by hand, below.

**The key is lost, with its copies**: nobody else can sign, but nor can you. Follow steps 2 to 4.

### By hand, on an installation

Compare the fingerprint with the one that the project publishes at two places, one of them outside GitHub if it can:

```sh
git fetch https://github.com/valentintraen/LifecycleGuard.git '+refs/tags/v*:refs/published/v*'
git show refs/published/v1.3.0:deploy/release-keys > deploy/release-keys-new
grep -v '^#' deploy/release-keys-new | cut -d' ' -f3- | ssh-keygen -lf -      # the fingerprint to compare
deploy/update.sh v1.3.0
```

`deploy/release-keys-new` replaces the keys of the installed version, until an update succeeds: the script then deletes it. Never create it for another reason.

## What the signature does not say

It says who published the version, not that its content is right. It does not say either that a more recent one exists: somebody who controls the network or the GitHub account can hide it, but not forge it.
