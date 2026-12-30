# Live connections: terminal, screen and local sites

The phone controls a Mac over the same encrypted link as the monitors, with a second protocol name: `cstate-live/1`. Older versions do not know the name and refuse it. The phone then says that cState on the Mac needs an update.

Three programs speak it:

| Program | Part |
| --- | --- |
| iPhone app | Opens channels through `cs_live_*` in `engine/include/cstate_core.h` |
| `cstate-monitor` (`engine/src/live.rs`, `engine/src/engine/remote.rs`) | Checks the device, its rights and its signature. Runs terminals and ports. Passes the screen on |
| `cState Remote.app` (`cstate-macos/Sources/CStateRemote`) | Captures the screen, posts input. Checks rights and signature again, by itself |

## Channels and frames

A channel is one two-way stream that the phone opens. Everything in it is a frame:

```
kind: u8 · length: u32, big-endian · bytes
```

The kind is an ASCII letter. A frame has at most 16 MB. An unknown kind is skipped. JSON is UTF-8.

The same frames go over the Unix socket between `cstate-monitor` and `cState Remote.app`, and between `cstate-monitor` and the holder of a terminal.

**Start**

1. Phone: `H`, the hello, in JSON: `{"kind":"terminal"|"port"|"prove"|"screen", …}`.
2. Mac, when the level is not proven on this connection: `C` with `{"level":"terminal","text":"…"}`. The phone signs the text and answers `S` with the raw signature. The Mac waits 60 seconds.
3. Mac: `R`, ready, in JSON. Or `E` with `{"code":"…","error":"…"}`, and the channel ends.

The text to sign, five lines with `\n` between them:

```
cstate-live/1
<level>
<id of the Mac>
<id of the phone>
<32 random bytes as 64 hex digits>
```

The phone signs only when the level is the one it asked for, and both ids are right. The signature is ECDSA over P-256 with SHA-256, DER. The key is in the Secure Enclave of the phone and needs Face ID or the passcode.

**Levels:** `actions`, `terminal`, `ports`, `look`, `control`. `control` includes `look`. `actions` needs no signature. `cstate-monitor` asks for one signature for each level and connection. `cState Remote.app` asks for one for each channel.

**Codes of `E`:** `grant` (the level is off for this device), `key` (the Mac does not know the key of this device), `proof` (the signature is wrong or late), `permission` (macOS does not allow it yet), `app` (cState Remote does not run), `locked`, `gone`, `busy`, `stopped` (a person ended it on the Mac), `limit`, `failed`.

## `terminal`

Hello: `{"kind":"terminal","id":null,"cols":80,"rows":24,"folder":null,"gentle":false}`. Without an id it starts a new shell. Ready: `{"id":"…","title":"…","new":true,"opens":true}`. `opens` means that the computer can show the terminal in a window.

One device has a terminal at a time, and the last one that opens it gets it. The other one gets `E` with the code `busy` and a sentence that names the new place. A phone that comes back by itself sends `gentle: true`. Then it gets `busy` when another device has the terminal, and does not take it.

On the computer, `cstate-monitor attach <id>` shows a terminal in the window that runs it, over the socket of the holder.

| Kind | Direction | Content |
| --- | --- | --- |
| `D` | Both | Bytes of the terminal |
| `N` | To the phone | A snapshot. The phone clears its terminal and feeds these bytes |
| `Z` | To the Mac | `{"cols":80,"rows":24}` |
| `K` | To the Mac | u64 big-endian: the bytes of `D` and `N` that the phone has used since the start of the channel |
| `T` | To the phone | `{"title":"…"}` |
| `X` | To the phone | `{"status":0}`. The shell ended |

When more than 256 KB are not confirmed with `K`, the Mac stops sending output. It sends `N` when the phone has caught up. Closing the channel leaves the shell running.

## `port`

Hello: `{"kind":"port","port":3000}`. Ready: `{}`. `D` carries bytes both ways. An empty `F` means that this side sends no more. The level is `ports`. The library on the phone uses it for `cs_live_forward`.

## `prove`

Hello: `{"kind":"prove","levels":["ports"]}`. The Mac asks for a signature for each level that is not proven yet, then sends `R` and ends. The phone uses it before `cs_live_forward`.

## `screen`

Hello:

```json
{"kind":"screen","want":"look","video":123456,"source":null,"maxWidth":1206,"maxHeight":2622,"fps":60}
```

`want` is `look` or `control`. `video` is a random u32. `source` is null (the main display), `{"type":"display","id":1}`, `{"type":"window","id":77}` or `{"type":"virtual","width":402,"height":874,"scale":3}`; the size of a virtual desktop is in points.

`cstate-monitor` passes the hello on, with three more fields that it knows for sure: `"phone":{"id":"…","name":"…"}`, `"mac":"<id>"` and `"channel":"<id of this session>"`. A phone cannot set them.

To the phone:

| Kind | Content |
| --- | --- |
| `R` | `{"control":true,"locked":false,"displays":[…],"windows":[…],"source":{…},"permissions":{"look":true,"control":true}}` |
| `L` | `{"displays":[…],"windows":[…]}` when the list changed, at most one each second |
| `I` | `{"locked":false,"source":{…},"width":2560,"height":1600,"points":{"width":1280,"height":800},"control":true,"note":null}` when one of these changed. `note` is a sentence for the person |
| `G` | The format of the video: count u8, then for each parameter set its length u32 and its bytes (VPS, SPS, PPS of HEVC). Before the first picture and after each change |
| `V` | One picture: number u32, flags u8 (1 = needs no other picture), time u64 in µs since the start, then the HEVC units, each with a length of 4 bytes |
| `P` | Position of the pointer in the source: x f32, y f32, from 0 to 1. Only when it moved |
| `Y` | The answer to `Y` |

A display is `{"id":1,"name":"Built-in","width":1728,"height":1117,"main":true,"virtual":false}`, a window `{"id":77,"app":"Xcode","bundle":"com.apple.dt.Xcode","title":"…","width":900,"height":700,"active":true}`. Sizes are in points.

To the Mac:

| Kind | Content |
| --- | --- |
| `K` | u32 number of the picture that arrived, u8: 1 asks for a full picture |
| `O` | Options that change: `{"source":…,"maxWidth":…,"maxHeight":…,"fps":…,"paused":true}` |
| `J` | A list of input events |
| `Y` | A question: `{"n":1,"ask":"menus"}`, `{"n":2,"ask":"controls"}`, `{"n":3,"press":"<id>"}`, `{"n":4,"set":"<id>","value":"…"}`, `{"n":5,"ask":"clipboard"}`, `{"n":6,"clipboard":"…"}`. The answer has the same `n` |

Input events:

| Event | Meaning |
| --- | --- |
| `{"t":"move","x":0.5,"y":0.5}` | The pointer to a place in the source |
| `{"t":"by","dx":4,"dy":-2}` | The pointer by points |
| `{"t":"down","b":"left","n":1}`, `{"t":"up",…}` | A button: `left`, `right`, `middle`. `n` is 2 for a double click |
| `{"t":"scroll","dx":0,"dy":-12,"phase":"began"}` | Points. `phase` is `began`, `changed` or `ended` |
| `{"t":"key","code":36,"down":true,"mods":["cmd"]}` | A key by its Mac key code. `mods`: `cmd`, `opt`, `ctrl`, `shift`, `fn` |
| `{"t":"text","s":"ačiū"}` | Text of any language |
| `{"t":"do","name":"missionControl"}` | `missionControl`, `appWindows`, `spaceLeft`, `spaceRight`, `showDesktop`, `spotlight`, `appSwitcher`, `wake` |

Positive `dy` moves the content down. The Mac repeats a held key by itself, so the phone sends one `down` and one `up`. The pictures leave out the pointer, and the phone draws it from `P`.

Answers to `Y`. All questions need `want: control`, and errors are `{"n":1,"code":"…","error":"…"}`:

| Question | Answer |
| --- | --- |
| `menus` | `{"app":"…","menus":[{"id","title","enabled","checked","shortcut","items":[…]}]}`. A separator is `{"line":true}` |
| `controls` | `{"app","window","complete","controls":[{"id","role","title","value","enabled","editable","x","y","width","height"}]}`. Places are from 0 to 1. `complete` is false when the window has more |
| `press`, `set`, `clipboard` with a text | `{"ok":true}` |
| `{"ask":"clipboard"}` | `{"text":"…"}` |
| `{"n":7,"bring":77}` | Moves this window to the virtual desktop: `{"ok":true}` |

**Virtual desktop.** macOS makes a sharp display only with two pixels for each point. A scale of 3 becomes 2 with the same number of pixels, so 402×874 becomes about 603×1311 points. `I` has the real size. While the display opens, `width` and `height` are 0. One device at a time can have it. The windows that were on it go back to their old places at the end; `remote-windows.json` next to the socket holds the places until then, also after a crash.

**Notes.** A `note` goes away after 8 seconds, with a new `I`.

**Speed.** `G` and `V` go on a stream of their own, from the Mac to the phone, with a low priority, so keys go first. The stream starts with the `video` number of the hello (u32). The library gives the app all frames through one callback.

The phone confirms each picture with `K`. The Mac encodes the next picture only when at most one is on its way, or when the oldest one is younger than the fastest answer of this session plus 50 ms. So a slow connection shows fewer pictures and stays current. Nothing is lost on the way, so no picture has to be repaired.

**Locked Mac.** Only the lock screen goes out: `source` is the main display, `windows` is empty, and `Y` answers `locked`. Unknown counts as locked. Input works only when **Unlock from the phone** is on.

## The socket of cState Remote

`remote.sock` in the folder of the monitor, for its user only (mode 0600). cState Remote accepts a program only with the code identifier `app.cstate.monitor` and the same team as itself. A build without a team accepts only a program that has no team either, and says so in its window.

More hellos on this socket, from `cstate-monitor` only:

| Hello | Answer |
| --- | --- |
| `{"kind":"status"}` | `R`: `{"version":"…","permissions":{"look":true,"control":false},"unlock":false,"devices":[{"id":"…","levels":["look"]}],"sessions":["<channel>"]}` |
| `{"kind":"grant","device":{"id":"…","name":"…","key":"<base64>"},"levels":["look","control"]}` | cState Remote asks for Touch ID or the password, keeps the key and answers `R` with the status. No levels take the rights away, without a question |
| `{"kind":"unlock","on":true}` | The same, for **Unlock from the phone** |
| `{"kind":"permission","level":"look"}` | Shows the way to System Settings. `R` with the status |
| `{"kind":"stop"}` | Ends all sessions. `R` with the status |

## Routes

Only the devices of the owner, and never a server. `local` means the app or the command on the Mac itself.

| Route | Who | Content |
| --- | --- | --- |
| `GET /v1/remote` | Device | `{"levels":["actions"],"key":true,"offers":["actions","terminal","ports","look","control"],"missing":{"look":"permission"}}`. `missing` says why a level does not work now: `permission`, `app` or `system`. It is right also while cState Remote does not run: `cState Remote --permissions` then says what macOS allows, at most every 15 seconds |
| `GET /v1/remote` | Local | `{"devices":[{"id","name","levels","key":true,"lastUsed"}],"offers":[…],"missing":{…},"unlock":false,"sessions":[…]}` |
| `PUT /v1/remote/key` | Device | `{"key":"<base64 of the public key, X9.63>"}`. A new key takes away all levels of this device. The same key changes nothing |
| `PUT /v1/remote/devices/{id}` | Local | `{"levels":[…]}`. For `look` and `control` cState Remote asks for Touch ID or the password |
| `PUT /v1/remote/unlock` | Local | `{"on":true}` |
| `POST /v1/remote/permission` | Local | `{"level":"look"}` |
| `POST /v1/remote/show` | Device, local | `{"level":"control"}`. Mac only: opens what the person has to do on the screen of the Mac. That is the guide of cState Remote when the device has the level and macOS blocks it, else **Settings, Remote control**. It changes no right. At most every 3 seconds. An older Mac answers 404 |
| `GET /v1/remote/sessions` | Local | The sessions of the last 90 days: `{"sessions":[{"id","device","name","level","started","ended","path","reason"}]}` |
| `DELETE /v1/remote/sessions` | Local | Ends all sessions now |
| `GET /v1/remote/terminals` | Device with `terminal`, local | `{"terminals":[{"id","title","folder","started","busy","attached","on"}]}`. `on` is the name of the device that has it now |
| `DELETE /v1/remote/terminals/{id}` | Device with `terminal`, local | Ends the shell |
| `POST /v1/remote/terminals/{id}/open` | Device with `terminal`, local | Mac only: opens the terminal in a window on the Mac, which takes it over |
| `GET /v1/remote/ports` | Device with `ports`, local | `{"ports":[{"port":3000,"program":"node"}]}` |
| `PUT /v1/relays` | Local | `{"urls":["https://…"],"devices":["<id>"]}`: the relays of the account and the devices they let in. The answer is `{"used":true}`. With a device outside of the list, or an open invitation, the computer stays on the public relays |

Actions use the queue of `/v1/mac/work` with the kind `action` and need the level `actions`: `{"id":"…","kind":"action","data":{"do":"shortcuts"}}`. The result is JSON, or `{"error":"…"}`.

| `do` | More fields | Result |
| --- | --- | --- |
| `shortcuts` | | `{"shortcuts":[{"id":"<uuid>","name":"…"}],"runs":true}`. `runs` means that the Mac knows the five actions below |
| `startShortcut` | `id`, `name`, `input` | `{"run":"<id>"}`. The shortcut goes on without the phone, for as long as it needs |
| `shortcutRun` | `run`, `seen` | `{"state":"running","mark":"…"}`. `state` is `running`, `asks`, `done` with `output`, or `failed` with `problem`. The Mac waits up to 8 seconds for a `mark` other than `seen`. `asks` has the number of the `window` on the Mac, and `locked`. The phone opens a screen session with this window as its source, which needs `control` |
| `stopShortcut` | `run` | `{}` |
| `shortcutLooks` | | `{"looks":{"<uuid>":"<mark>"},"access":"yes"}`. `access` is `ask` while macOS asks the person if cState may read Shortcuts, `reading` after that, `no` after a refusal, and `failed` when Shortcuts did not answer. The Mac answers after at most 15 seconds, so the phone asks again after `ask` and `reading` |
| `shortcutIcons` | `ids`: at most 24 marks | `{"icons":{"<mark>":"<PNG in base64>"}}` |
| `runShortcut` | `id`, `name`, `input` | `{"output":"…"}`. It waits for the end, for Siri and older phones. A shortcut that asks something gives an `error` and goes on on the Mac |
| `apps` | | `{"running":[{"id":"<bundle id>","name":"…","active":true}],"all":[{"id","name"}],"volume":0.5,"muted":false,"playing":["Music"],"icons":true}`. `volume` is missing when the sound output has none. `playing` has the apps that use the sound output, and is missing before macOS 14.2. `icons` means that the Mac knows `icons` and `sound` |
| `icons` | `ids`, at most 24 | `{"icons":{"<bundle id>":"<PNG in base64>"}}`. An app without an icon has an empty text |
| `sound` | | `{"volume":0.5,"muted":false,"playing":["Music"]}` |
| `openApp`, `quitApp` | `id` | `{}` |
| `setVolume` | `value` 0 to 1, or `muted` | `{"volume":0.5,"muted":false}` |
| `media` | `key`: `play`, `next`, `previous` | `{}` |
| `readClipboard` | | `{"text":"…"}` |
| `writeClipboard` | `text` | `{}` |

Nothing of a session is written down: no picture, no key, no command and no output. The table `live_sessions` has only who, when, which level and which path.
