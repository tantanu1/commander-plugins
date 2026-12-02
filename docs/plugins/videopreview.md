# Video preview (libVLC)

Plays video and audio files in the **Lister (F3)** and the **quick view (Ctrl+Q)** with
minimal controls. It uses libVLC, the playback engine of the VLC media player from VideoLAN;
a copy of libVLC 3.0.24 comes with the plugin, so VLC does not have to be installed.
Windows only (x64 and arm64), Commander 0.0.49 or newer.

## What it shows

mp4 mkv avi mov webm wmv flv m4v mpg mpeg ts m2ts 3gp ogv, and audio: mp3 flac wav ogg m4a opus.
Audio-only files show their name over a black area with the same controls. A file libVLC
cannot play says so. Other files go to Commander's own viewer as before (key 4 in the Lister
cycles plugins and the built-in views).

## Controls

| | |
|---|---|
| Play / pause | the button at the left, a click on the picture, or **Space** |
| Seek | the long slider (elapsed / total time next to it), or **Left / Right** (5 s) |
| Volume | the short slider, or **Up / Down** |
| Sound on / off | the speaker button, or **M** |

Keys work while the player has the keyboard: click it first. After the end, play starts the
file again. In the quick view a file starts once the cursor rests on it (fast scrolling stays
smooth). In the Lister, **Esc**, **N / P**
(next / previous file) and **1-5** still go to the Lister. In the quick view the file panel
keeps the keyboard (cursor keys move to the next file, which starts at once); after a click
on the player, **Esc** or **Tab** hands the keyboard back to the panel.

## Settings (Options > Plugins > Video preview > Settings)

| Setting | Default | |
|---|---|---|
| Start playing when a file opens | on | off: press Space or the play button |
| Sound off at first in the quick view | on | scrolling through files stays quiet |
| Sound off at first in the Lister | off | |
| libVLC folder | empty | another libVLC 3.x (64-bit) folder: libvlc.dll, libvlccore.dll, plugins\ |

Saved in `%APPDATA%\commander\videopreview.toml`. The libVLC folder applies after a restart of Commander.

## Where libVLC comes from

1. The bundled copy: `libvlc\` in the plugin folder.
2. The "libVLC folder" setting.
3. An installed VLC media player 3.x, 64-bit (registry `HKLM\SOFTWARE\VideoLAN\VLC`, then
   `C:\Program Files\VideoLAN\VLC`).

A libVLC for another CPU (for example 32-bit VLC) is skipped. Without any libVLC the plugin
stays quiet and Commander shows the file in its own viewer.

## Licenses

The plugin is MIT. libVLC and its bundled modules are LGPL-2.1-or-later (COPYING.LIB), kept as
separate DLLs you may replace with your own libVLC 3.x build. NOTICE.txt lists every library
inside them; their exact source code is attached to the same GitHub release as the zip
(`videopreview-src-*` files); LIBVLC-LICENSES.md lists every bundled file and its license. VLC is a
trademark of VideoLAN; this plugin is not made or endorsed by VideoLAN.
