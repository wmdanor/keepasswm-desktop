# KeePassWM

KeePassWM is a password manager for Linux. It keeps your logins, one-time codes, passkeys and SSH keys in an encrypted [KeePass](https://keepass.info) database file (`.kdbx`) that you store where you want.

It is an **unofficial fork of [KeePassXC](https://keepassxc.org)**, not made or endorsed by the KeePassXC team. Encryption, the database format, Auto-Type and most other parts come from KeePassXC. KeePassWM adds its own main window, inspired by 1Password, and links to its own Android app and browser extension.

## How it differs from KeePassXC

- **Three-pane window.** Navigation, the entry list and the entry sit side by side, and you edit entries in place. It comes in a light and a dark theme.
- **Quicker ways to find things.** Filters for logins, one-time codes, passkeys and favorites, and lists of weak, reused and expired passwords.
- **Item templates.** Credit card, bank account, secure note, Wi-Fi network, identity and SSH key are built in. You can add your own, and custom fields keep the order you give them.
- **Auto-Type picker.** Search for an entry and choose what to type. If the database is locked, a small window asks you to unlock it first.
- **One-click and automatic sync.** The Sync button syncs with your main target and shows whether your changes have reached it. If you allow it, KeePassWM also syncs by itself.
- **In-app updates.** KeePassWM installs new versions of the AppImage itself, after checking their signature.
- **The classic window is still there.** The theme menu switches between the Modern and the Classic (KeePassXC) interface. Settings, reports and imports use KeePassXC's own dialogs in both.

One window shows one database at a time, without KeePassXC's database tabs. Only Linux builds are published.

## Install

1. Download `KeePassWM-*-x86_64.AppImage` from the [latest release](https://github.com/wmdanor/keepasswm-desktop/releases/latest). It needs a 64-bit Intel or AMD computer.
2. Make it executable and start it:
   ```bash
   chmod +x KeePassWM-*-x86_64.AppImage
   ./KeePassWM-*-x86_64.AppImage
   ```

KeePassWM can be installed next to KeePassXC. It has its own settings in `~/.config/keepasswm` and opens the same database files.

The command-line tools are inside the AppImage: add `cli` to run `keepassxc-cli`, or `proxy` to run `keepassxc-proxy`.

### Update

Open the database menu → **Updates & Previews…** and install the newest stable version. You can also let KeePassWM check on every start. The **Previews** tab has test builds of open pull requests. They are unreviewed code, so KeePassWM asks before it installs one. Try them only with a copy of your database. To go back, install the latest version from the **Stable** tab.

Stable AppImages also carry the standard [AppImage update information](https://docs.appimage.org/packaging-guide/optional/updates.html), so tools such as AppImageUpdate, Gear Lever and AppImageLauncher can update them. These tools do **not** check the Ed25519 release signature — they trust whatever is published on the GitHub releases page — so use the built-in updater if you want the signature check. Pull request previews carry no update information.

### Moving from KeePassXC Modern

KeePassWM was called KeePassXC Modern until version `2.8.0-modern-gui.<N>`. Its first start copies your settings from `~/.config/keepassxc-modern`. If you use the built-in SSH agent, also change the socket name as described in the [release notes](RELEASE_NOTES.md#renamed-to-keepasswm).

## The KeePassWM apps

| App | What it does |
| :--- | :--- |
| **KeePassWM for Linux** (this repository) | Manages your database on the computer. |
| [KeePassWM for Android](https://github.com/wmdanor/keepasswm-android) | Opens the same database on your phone, with autofill. A fork of Keepass2Android. |
| [KeePassWM browser extension](https://github.com/wmdanor/keepasswm-extension) | Fills logins, one-time codes and passkeys in Firefox and Chromium-based browsers. It gets them from the desktop app, which must be running. |

The computer and the phone share the database file, not an account. Put the file somewhere both can reach, such as your own server or a synced folder. Templates, favorites, custom field order, one-time codes and passkeys work in both apps.

**Sync over SFTP.** Under **Database Settings > Remote Sync**, enter your server, the user, the path of the database and the entry with your SSH key. KeePassWM connects by itself, without `ssh-agent` or `~/.ssh/config`. It asks you to confirm the server the first time and remembers it in `~/.ssh/known_hosts`. An interrupted upload leaves the old file on the server as it was. If another device saved in the meantime, KeePassWM merges again before it uploads.

- The user on the server only needs SFTP, no shell, and has to be able to create, rename and delete files in the folder of the database.
- If the server locks the user into a folder (`ChrootDirectory` in OpenSSH), write the path as seen from inside it. Put the database in a subfolder that belongs to the user, because OpenSSH requires that the locked folder itself does not.
- After an upload, the file belongs to this user and their group. Keep that in mind if other accounts on the server read it.
- `@revoked` lines in `known_hosts` are not checked. For a server that is not known yet, compare the fingerprint before you confirm it.

**Automatic sync.** The Sync button syncs with your main target, and the arrow next to it opens the status, the other targets and the setup. If you have several targets, choose the main one under **Database Settings > Remote Sync**. There you can also turn on **Sync automatically on this computer**. KeePassWM then syncs after you unlock the database, after you save, when the network comes back and every five minutes.

- Both settings are kept on this computer, not in the database. Turn automatic sync on once on each computer.
- If the target changes in any way, for example because another device edited it, automatic sync pauses until you check the target and turn it on again.
- Automatic sync never asks you anything and doesn't interrupt your work. It waits while you edit an entry or have unsaved changes. When it needs you, for example to confirm a new server, the Sync button says so.
- It works with custom commands too, and runs them without asking each time.
- The settings of the target are checked for changes, but not the content of the SSH key entry.
- If your database needs a touch of a hardware key, merging changes from the server can need one too.

**Custom commands** are still there for everything else and run exactly as you wrote them. KeePassWM checks for changes right before the upload, but an interrupted upload can leave an incomplete file on the server.

Keep older versions of the database on the server, for example with file system snapshots or a regular backup. Syncing merges changes from both sides, so it also copies a wrong edit or a move to the recycle bin. KeePassWM doesn't set this up for you.

For the browser extension, turn on **Enable browser integration** in the settings and follow [its instructions](https://github.com/wmdanor/keepasswm-extension#installation).

## Build from source

[INSTALL.md](INSTALL.md) lists the build requirements, which are the same as for KeePassXC, plus the OpenSSL headers (`libssl-dev`). The build downloads [libssh](https://www.libssh.org) if the system has none that is new enough. Then run:

```bash
git clone https://github.com/wmdanor/keepasswm-desktop.git
cd keepasswm-desktop
./scripts/dev/configure.sh
cmake --build build -j"$(nproc)"
```

[AGENTS.md](AGENTS.md) describes the code, the tests and the rules for changes. The source code and the programs `keepassxc`, `keepassxc-cli` and `keepassxc-proxy` keep their original names, so that changes from KeePassXC are easy to merge.

## Problems and security reports

Report problems with KeePassWM in [this repository](https://github.com/wmdanor/keepasswm-desktop/issues), not to the KeePassXC team. Report a vulnerability privately to the maintainer of this repository. [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](.github/CONTRIBUTING.md) come from KeePassXC and apply to that project.

## Credits and license

KeePassWM is built on the work of the [KeePassXC team](https://github.com/keepassxreboot/keepassxc) and, before it, KeePassX. If you find it useful, consider [supporting KeePassXC](https://keepassxc.org/donate/). It syncs over SFTP with [libssh](https://www.libssh.org) (LGPL 2.1).

The code is licensed under GPL-2 or GPL-3. [COPYING](COPYING) lists the licenses of third-party files.
