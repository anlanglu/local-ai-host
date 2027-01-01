# Set up a host

One script turns a Mac into a host: a computer whose AI models you, and the people you invite, use from the L&S app, a
browser or OpenCode. It is safe to run again: it skips what is done.

## A host of your own

You need a Mac with Apple silicon that stays on (16 GB of memory runs a small model, 24 GB or more a better one), about 20 GB
of free space, and a free [Tailscale](https://tailscale.com) account.

```bash
git clone https://github.com/anlanglu/local-ai-host ~/repos/local-ai-host
~/repos/local-ai-host/setup/new-host.sh
```

It shows its plan and asks first. Then it installs Homebrew, Tailscale, oMLX and OpenCode, downloads a model that fits, and asks what
to call the host. It asks for your password (Homebrew), a Tailscale login, and your OK to **Funnel**, which makes the address public;
only people with a key get in. At the end it prints a link for your own key: open it on your iPhone or in a browser. Everyone else you
invite from there: Settings > Key > People with a Key.

```bash
setup/new-host.sh --check            # show the plan, change nothing
setup/new-host.sh update             # the newest version (a host never updates by itself)
setup/new-host.sh remove             # stop being a host; keeps models, keys and logs
setup/new-host.sh --models my.txt    # other models: one Hugging Face link per line
setup/new-host.sh --name "Garden Host"   # what people see it called (or edit ~/.local_ai/host.json)
```

What you take on when others use it: [SECURITY.md](../SECURITY.md).

## If something fails

Run the same command again. The log is `~/.local_ai/logs/setup.log`.

## A big host, or moving one

With `--copy-from` or `--download` the script sets up everything this repo has: the big chat models, pictures, video, 3D and Studio. That
needs 48 GB of memory for anything beyond chat (128 GB for all of it), and about 1 TB.

```bash
./new-host.sh --copy-from you@old-host.local                                       # from the old host, over Thunderbolt or the network
./new-host.sh --copy-from you@old-host.local --data-dir /Volumes/Models/local-ai   # the models on an external APFS drive
./new-host.sh --download                                                           # no old host: from Hugging Face (needs a token)
```

The old host needs **Remote Login** on (System Settings > General > Sharing). Copying 1 TB over Thunderbolt takes half an hour to an hour.

```bash
./new-host.sh --copy-from ... --skip video,comfy                  # leave out heavy parts
./new-host.sh --copy-from ... --place comfyui=/Volumes/B/local-ai # one folder elsewhere
./new-host.sh export /Volumes/T7/local-ai-export                  # on the OLD host: copy to a drive instead
./new-host.sh --copy-from /Volumes/T7/local-ai-export             # then, on the new Mac
./new-host.sh move comfyui /Volumes/B/local-ai                    # move a folder later
./new-host.sh --help                                              # everything else
```

A moved host starts with no keys: invite everyone again, and they rerun the OpenCode installer with the new key. Point a website at the new
address with `setup/set-host-url.sh https://<new-host>.ts.net --push`. Then stop the services on the old host, turn off Funnel and
remove it from Tailscale.

## The address

People type your host's address (`local-ai.<tailnet>.ts.net`) in the app, or open your link. With a website of your own they can type its name
instead: put a file `local-ai-host.json` at its top level with `{"host": "https://local-ai.<tailnet>.ts.net"}`. If you have a chat
page there too, `--web https://your.site/chat.html` makes links use it; otherwise every host serves its own.
