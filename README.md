# VPN clients with client-side split tunneling

Both eduVPN clients that this work touches, combined into one repository so the Android and
Windows sides of the split tunneling feature can be developed and reviewed together.

> **Not an official eduVPN repository.** eduVPN is a trademark of The Commons Conservancy. The
> clients here are derived from the upstream projects and are **not** rebranded, so nothing built
> from this tree should be distributed under the eduVPN, Let's Connect! or govVPN names.

## Layout

| Path | Upstream | Stack |
| --- | --- | --- |
| [`android/`](android) | [eduvpn/android](https://github.com/eduvpn/android) | Kotlin, Gradle; `ics-openvpn` and `wireguard-android` as submodules |
| [`windows/`](windows) | [Amebis/eduVPN](https://github.com/Amebis/eduVPN) | C# / .NET Framework 4.8 / WPF, MSBuild; builds the eduVPN, Let's Connect! and govVPN clients from one tree |

Each directory is a `git subtree` with the **full upstream history** preserved — 3461 commits in
total — so `git blame` on any file still names the original author and commit.

One rough edge: `git log -- android/<path>` stops at the subtree merge, because Git's history
simplification treats that merge as the point where the path appeared. The upstream history is all
there, just behind the merge's second parent, with paths relative to the client root:

```sh
# the subtree merges
git log --oneline --merges --max-count=4

# 37 commits of history for MainActivity.kt, not 1
git log --oneline "$(git rev-list --grep="Add 'android/'" -1 HEAD)^2" \
    -- app/src/main/java/nl/eduvpn/app/MainActivity.kt
```

There is deliberately **no shared code** between the two. The clients share only
[`eduvpn-common`](https://github.com/eduvpn/eduvpn-common) (Go), which each embeds as its own
submodule and which was out of scope here; Kotlin and WPF cannot share an implementation. The two
split tunneling implementations are instead kept *structurally* parallel — same mode and DNS model,
same stored schema fields, same emitted OpenVPN directives — and each has a test asserting that
WireGuard and OpenVPN produce identical route sets for the same settings.

## Getting the submodules

`.gitmodules` at the root maps all eight submodules with their paths rewritten for this layout
(`android/ics-openvpn` rather than `ics-openvpn`, and so on). The per-client `.gitmodules` files
inside `android/` and `windows/` are kept as upstream wrote them — Git ignores any `.gitmodules`
outside the root, and rewriting them would conflict on every `git subtree pull`.

```sh
git submodule update --init --recursive
```

Two of the Android submodule commits recorded upstream no longer exist on their remotes; see
[`android/CHANGES.md`](android/CHANGES.md) and the *Make the build work again on this fork*
commit for what was repointed and why.

## Tracking upstream

Nothing in this repository is wired to upstream automatically. To pull changes in:

```sh
git remote add android-upstream https://github.com/eduvpn/android.git
git subtree pull --prefix=android android-upstream master

git remote add windows-upstream https://github.com/Amebis/eduVPN.git
git subtree pull --prefix=windows windows-upstream master
```

Subtree merges across a prefix are noticeably more work than a plain `git pull`, which is the main
cost of combining the repositories. The two single-client forks
([JafarBadour/android](https://github.com/JafarBadour/android),
[JafarBadour/eduVPN](https://github.com/JafarBadour/eduVPN)) are still intact if a straight
upstream merge is ever needed.

## Split tunneling

User-controlled, client-side split tunneling as a per-server setting, off by default, surviving
config refreshes. The server keeps pushing its normal full-tunnel configuration; the client
rewrites what it hands to the tunnel.

- Route include/exclude lists in CIDR notation, for WireGuard and OpenVPN, on both platforms
- Per-app lists on Android (bypass or allow), and on Windows x64 (only the chosen apps use the
  VPN), the latter through Mullvad's Microsoft-signed split tunnel driver — see
  [`windows/eduSplitTunnel/README.md`](windows/eduSplitTunnel/README.md)
- Matching DNS behaviour
- Settings UI, versioned per-server persistence, tests, docs

Full behaviour, the settings schema, the kill-switch and DNS matrices and the known limitations are
documented per client:

- [`android/docs/SPLIT_TUNNELING.md`](android/docs/SPLIT_TUNNELING.md)
- [`windows/doc/SPLIT_TUNNELING.md`](windows/doc/SPLIT_TUNNELING.md)

### Build and test status

| | Status |
| --- | --- |
| `android`: `./gradlew :app:testBasicDebugUnitTest` | 42 tests pass |
| `android`: `./gradlew :app:compileBasicDebugAndroidTestKotlin` | compiles |
| `android`: `./gradlew :app:lintBasicDebug` | needs `ics-openvpn`'s C++ submodules and a Go toolchain for `:common` |
| `windows`: `eduVPN.sln` | Builds with VS 2022 Build Tools (x64 Release, no warnings); the 66 tests in `eduVPN.Tests`, `eduEx.Tests` and `eduOpenVPN.Tests` pass |
| `windows`: `nmake builddeps setup` | Builds the MSI and EXE installers; see the notes below |

The Windows build installs as **eduVPN DEBUG**, side by side with an official eduVPN client: own
product IDs, install folder and service instance (`$eduVPNDebug`), and no self-updating. See
[`windows/eduVPN.mak`](windows/eduVPN.mak).

Building the installers needs, besides what
[`windows/doc/Development.md`](windows/doc/Development.md) lists: the .NET Framework **4.8.1**
targeting pack and SDK (the projects target 4.8.1), and — when `nmake` is started from a shell
other than a plain VS command prompt — `WIX` set to the WiX 3.14 folder, `C:\Windows\System32`
ahead of any GNU `tar` on `PATH`, and `NoDefaultCurrentDirectoryInExePath` unset.

No on-device or against-a-live-server testing has been done.

`android/build_app_git.sh` is a release script that clones its own copy from a hard-coded
`GIT_REPO=https://codeberg.org/eduVPN/android`, so it builds *upstream*, not this tree — it was
left untouched. Point `GIT_REPO` at this repository and adjust `APP_DIR` if you ever want a signed
build from here.

## Licence

Both clients are GPLv3, and that is unchanged — the subtrees keep their own licence files and
per-file headers:

- [`android/COPYING`](android/COPYING)
- [`windows/LICENSE`](windows/LICENSE)

[`COPYING`](COPYING) at the root is the same GNU GPL v3 text, for the repository as a whole. Every
file added for split tunneling carries a `GPL-3.0+` header.
