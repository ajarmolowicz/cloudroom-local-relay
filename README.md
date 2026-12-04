# Cloudroom Local Relay

A Cloudroom plugin that lets SSH machines and Cloudroom windows on other computers reach one Cloudroom server
without exposing it to the network and without a hosted relay.

The plugin listens on `127.0.0.1:39880` on the server computer and forwards HTTP and WebSocket traffic to the
server with the server's own loopback headers (`experimental_loopbackHeaders`), the same mechanism Cloudroom
Connect uses for its cloud relay. Other computers reach the listener only through SSH port forwards.

## Access control

Every request must carry one of:

- **A machine key** (`x-room-local-relay-machine` header). Issued per machine through the plugin's
  server-access provider, or by `adopt`. Machine traffic is marked `x-room-gate-auth: machine`, so Cloudroom
  applies its machine restrictions (no enrollment keys, no app-only approvals, no host management).
- **A window cookie** (`room_local_relay`, HttpOnly, SameSite=Strict). Issued by pairing with a one-time code
  from `room-cli local-relay pair` (10 minutes, one window, 5 attempts). Window traffic is marked
  `x-room-gate-auth: session`.

Requests without either are refused. Callers cannot set the gate headers themselves. Relayed callers cannot
reach this plugin's own routes, so a machine cannot mint a window cookie. `room-cli` refuses plugin commands
from sandboxed agents, so a pairing code is only available to callers the server already trusts.

## Install

```sh
room-cli plugin install <path-or-git-url>   # approve the install in the Cloudroom app
room-cli settings general defaultMachineAccess local-relay
```

## SSH machines

Each machine needs a reverse tunnel from the server computer so that `127.0.0.1:39880` on the machine reaches
the relay:

```sh
ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -R 127.0.0.1:39880:127.0.0.1:39880 <machine>
```

`examples/cloudroom-tunnel@.service` keeps one running per machine with systemd
(`systemctl --user enable --now cloudroom-tunnel@<ssh-host>`).

New machines added in Settings → Machines use the relay automatically once `defaultMachineAccess` is
`local-relay`. A machine enrolled before the plugin keeps its old server URL; re-point it in place, keeping its
machine ID and threads:

```sh
room-cli local-relay adopt <host-id>   # host IDs come from `room-cli machine list`
```

`adopt` connects with the machine's SSH target, rewrites the daemon's `config.json` and systemd unit
(`--server-url`) to the relay with a machine key, keeps `*.pre-relay` copies of both, and restarts that
daemon. It requires a Linux machine whose daemon runs as a systemd user service.

## Windows on other computers

1. Forward the relay port: `ssh -N -L 39880:127.0.0.1:39880 <server-computer>`.
2. In the Cloudroom app: Window ▸ Server ▸ custom URL `http://127.0.0.1:39880`. In this mode the app starts no
   server of its own. To skip the first-run local server, write
   `{"customServerUrl":"http://127.0.0.1:39880","target":"custom"}` to `server-target.json` in the app's
   user-data folder before the first launch.
3. Run `room-cli local-relay pair` on the server computer and enter the code in the window.

Signed human-click actions (plugin and skill installs, computer-use and GPU approvals) still need the server
computer's own window.

## Commands

| Command | Effect |
| --- | --- |
| `room-cli local-relay pair` | Print a one-time pairing code for one window |
| `room-cli local-relay status` | Show the listener, paired windows and machine keys |
| `room-cli local-relay forget-windows` | Sign out every paired window |
| `room-cli local-relay adopt <host-id>` | Re-point an enrolled SSH machine at the relay |
| `room-cli local-relay forget-machine <host-id>` | Revoke a machine's relay key |

## Limits

- Uses `experimental_` plugin SDK APIs, which can change between Cloudroom releases.
- Removing an adopted machine does not revoke its relay key (Cloudroom only notifies the provider that issued
  the original grant); run `forget-machine`.
- Changing the port setting takes effect after a Cloudroom restart.

## Scripts

`scripts/patch-remote-icon.sh` is a separate, unofficial patch for an extracted Cloudroom Linux AppImage. It
is not part of the plugin. Threads that run on another machine get a blue laptop icon in the sidebar with a
"Runs on <machine>" tooltip. It edits minified code and stops with an error when a release changes that code.

```sh
Cloudroom-x86_64.AppImage --appimage-extract
scripts/patch-remote-icon.sh squashfs-root   # then run squashfs-root/AppRun
```

## License

Apache-2.0
