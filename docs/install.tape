# The README's install demo: the one-liner on a fresh Fedora 44 machine, then a
# first sandboxed command. `gr8-demo` is an ssh host (an entry in ~/.ssh/config)
# for a fresh Fedora VM whose user demo may sudo without a password; record with
#   vhs docs/install.tape
# and shrink it losslessly with gifsicle -O3 --batch docs/install.gif.
Output docs/install.gif

Require ssh

Set Shell bash
Set FontSize 18
Set Width 1400
Set Height 800
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 45ms
Set CursorBlink false

# Log in to the fresh machine off camera.
Hide
Type "ssh -q -t gr8-demo"
Enter
Wait+Screen /demo@fedora/
Type "clear"
Enter
Sleep 500ms
Show

Sleep 1s
Type "curl -fsSL https://raw.githubusercontent.com/atgreen/gr8/main/install.sh | sh"
Sleep 800ms
Enter
Wait+Screen@120s /is installed/
Sleep 2s

# The node takes most of a minute to come up: cut to it ready.
Hide
Wait+Screen@300s /Start a sandboxed agent/
Sleep 1s
Show
Sleep 3.5s

Type "clear"
Enter
Sleep 600ms
Type "mkdir project && cd project"
Enter
Sleep 600ms
Type "gr8 bash -c 'whoami; curl -sS https://example.com'"
Sleep 800ms
Enter
Wait+Screen@60s /\[d\]eny always/
Sleep 2.5s
Type "n"
Wait+Screen@60s /curl: \(/
Sleep 4s
