# TPShell-Inject

A runtime DLL loader games protected by **TPShell** and **AntiCheatExpert (ACE)**. It manual-maps a DLL into an already-running protected process and runs it via thread hijack, with no changes to game files..

## Tested on

| Game | Version |
| --- | --- |
| Azur Promilia (CN) | 1.0.2.2 |
| Silver Palace | 1.0.1.0 |

## Usage

Run `injector.exe` (it elevates). With no `injector.ini` beside it, it opens file dialogs to pick the target `.exe` and the DLL, writes `injector.ini`, then waits for the process to appear and injects. A config path can be passed as the first argument.

```ini
[target]
process = AzurPromilia.exe   ; ';'-separated names; largest working set wins
dll     = observer.dll       ; ';'-separated; absolute or relative to the exe
method  = hijack             ; hijack (default) | manualmap
```

Injected DLLs should link the static CRT (`/MT`).

## Relationship to TPGate

[TPGate](https://github.com/DynamiByte/TPGate) reaches the same goal by replacing the game's TPShell DLL offline; TPShell-Inject instead injects at runtime with TPShell and ACE active. Different approach, pick per target.
