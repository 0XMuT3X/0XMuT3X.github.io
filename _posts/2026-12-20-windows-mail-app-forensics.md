---
title: "Windows Mail App Forensics"
date: 2026-12-20 12:00:00 +0200
categories: [Digital Forensics]
tags: [forensics, dfir, windows, email, registry, hxstore, ese, userassist, store-vol, regripper, incident-response, artifact-analysis]
mermaid: true
image:
  path: /assets/img/posts/windows-mail-app-forensics/thumbnail.png
  alt: "Windows Mail App Forensics"
---

This post covers the forensic acquisition and analysis of the built-in Windows 10/11 Mail app. It walks through both storage models you will run into during an exam: the legacy Comms/Unistore model (with its `store.vol` ESE database) and the newer `HxStore.hxd` format used by the modern Mail/Outlook app. It also covers how to prove the app was actually used through registry artifacts such as UserAssist, and how to pull readable text out of the binary stores with `strings`.

## 1. Architecture Overview

Before touching any files, it helps to understand that Windows Mail has used two completely different storage backends over the years. Which one you find on a machine depends on the Windows build and whether the user ever switched to "New Outlook." On many systems you will find traces of both, so the first job of any exam is working out which model actually holds the data.

```mermaid
graph LR
    subgraph legacy["Legacy Model (Win 8 to early Win 10)"]
        UV["Unistore\data\"]
        SV["store.vol (ESE DB)"]
    end

    subgraph modern["Modern Model (Win 10 late builds / Win 11)"]
        HX["HxStore.hxd"]
    end

    WM["Windows Mail App<br/>(HxOutlook.exe)"] --> legacy
    WM --> modern

    UV -->|".dat = HTML bodies"| B1["Email Bodies"]
    UV -->|"subdir 7"| B2["Attachments"]
    SV -->|"Message table"| B3["Metadata / Index"]

    HX -->|"@body blocks"| B4["Email Bodies"]
    HX -->|"LZ4 compressed"| B5["Full Message Store"]
```

> On newer builds where "New Outlook" is active, the `store.vol` Message table may be empty because all mail storage has migrated to `HxStore.hxd`. Always check both locations before concluding there is no mail on the machine.

## 2. Artifact Location Map

This section is the reference map for where mail data lives on disk. Keep it open while you work: it shows the full filesystem layout, breaks down what each legacy subdirectory contains, describes the modern `HxStore.hxd` container, and lists the supporting artifacts that can carry copies of mail content even when the primary stores are gone.

### 2.1 Filesystem Layout

The two storage models sit in two very different places. The legacy data lives under `Comms`, while the modern store lives inside the UWP package folder under `Packages`. The tree below shows both at once.

```mermaid
graph TD
    ROOT["C:\Users\username\AppData\Local\"]

    ROOT --> COMMS["Comms\"]
    ROOT --> PKG["Packages\microsoft.windows<br/>communicationsapps_8wekyb3d8bbwe\"]

    COMMS --> UNI["Unistore\data\"]
    COMMS --> UNIDB["UnistoreDB\"]

    UNI --> D0["0\ Phone sync data"]
    UNI --> D2["2\ Contact lists"]
    UNI --> D3["3\ Email bodies (.dat)"]
    UNI --> D5["5\ Calendar invites"]
    UNI --> D7["7\ Attachments"]
    UNI --> D33["33\ Appointment bodies"]

    UNIDB --> SVOL["store.vol (ESE database)"]

    PKG --> LS["LocalState\"]
    LS --> HXFILE["HxStore.hxd"]
```

Quick reference paths:

```
# Legacy email bodies (HTML inside .dat files)
C:\Users\<user>\AppData\Local\Comms\Unistore\data\3\

# Legacy ESE metadata database
C:\Users\<user>\AppData\Local\Comms\UnistoreDB\store.vol

# Modern mail store
C:\Users\<user>\AppData\Local\Packages\microsoft.windowscommunicationsapps_8wekyb3d8bbwe\LocalState\HxStore.hxd
```

### 2.2 Legacy Storage: Comms / Unistore Detail

The legacy model spreads its data across numbered subdirectories under `Unistore\data\`, each holding a different kind of item, plus the `store.vol` database that ties it together. The table below shows what each path holds and how useful it tends to be in an investigation.

| Sub-path | Contains | Format | Forensic Value |
|---|---|---|---|
| `Unistore\data\0\` | Windows Phone sync data | Binary | Low, only relevant for phone-linked accounts |
| `Unistore\data\2\` | Contact lists per account | Binary | Medium, enumerates contacts the suspect communicated with |
| `Unistore\data\3\` | Email bodies | `.dat` files (HTML inside) | High, full email content; rename to `.html` to read |
| `Unistore\data\5\` | Calendar invitations | Binary (strings visible in hex) | Medium, meetings, appointments, alibis |
| `Unistore\data\7\` | Email attachments | Original file types | High, exfiltrated documents, malware samples |
| `Unistore\data\33\` | Appointment and meeting-invite bodies | Binary (strings visible in hex) | Medium, Webex/Teams/Zoom invite details |
| `UnistoreDB\store.vol` | ESE database, email metadata | ESE (JET Blue) | High, timestamps, recipients, subjects, folder structure |

A fast win here: the `.dat` files in `data\3\` are essentially HTML. Rename any `.dat` to `.html` and open it in a browser to read the email body immediately, with its original formatting intact.

### 2.3 Modern Storage: HxStore.hxd

Newer builds move everything into a single proprietary container, `HxStore.hxd`. It is not an ESE database and it is not documented by Microsoft, but it is not encrypted either, which means readable content can be recovered once you understand its layout. The full path is:

```
C:\Users\<username>\AppData\Local\Packages\microsoft.windowscommunicationsapps_8wekyb3d8bbwe\LocalState\HxStore.hxd
```

The file is a block-based container. It starts with a magic header, followed by LZ4-compressed data blocks, each of which can hold message bodies marked with an `@body` tag.

```mermaid
graph TD
    subgraph hxstore["HxStore.hxd Internal Layout"]
        HEADER["Magic Header: Nostromoh"]
        HEADER --> BLOCKS["LZ4-Compressed Data Blocks"]
        BLOCKS --> B1["Block 1<br/>CRC-32 | CRC-32"]
        BLOCKS --> B2["Block 2<br/>CRC-32 | CRC-32"]
        BLOCKS --> BN["Block N<br/>CRC-32 | CRC-32"]

        B1 --> MSG1["@body marker: Subject + Message Text"]
        B2 --> MSG2["@body marker: Subject + Message Text"]
        BN --> MSGN["@body marker: Subject + Message Text"]
    end
```

| Property | Detail |
|---|---|
| File header | Begins with the ASCII magic bytes `Nostromoh` |
| Internal format | Proprietary block-based container with LZ4-compressed data blocks |
| Integrity | Each block carries two CRC-32 checksums for offset validation |
| Encryption | Not encrypted; content is compressed but readable after decompression |
| Email storage | Message bodies stored as blocks, searchable by the ASCII marker `@body` |
| Thread structure | Newer replies stack above older messages in the same thread block |
| Timestamps | Some message bodies have timestamps stored alongside them |

`HxStore.hxd` is still largely undocumented by Microsoft. Its internal structure resembles the older `store.vol` ESE format, but it uses a custom block container instead of ESE pages.

### 2.4 Supporting Artifact Locations

Even if the primary stores are deleted or overwritten, mail content and evidence of mail usage often survive in other places. These secondary sources are worth checking in every exam.

| Artifact | Path | Forensic Value |
|---|---|---|
| Windows Search index | `C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb` | May contain cached email text even if originals are deleted |
| Notifications DB | `C:\Users\<user>\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db` | Mail notification previews (sender, subject line snippets) |
| Prefetch | `C:\Windows\Prefetch\HXOUTLOOK.EXE-*.pf` | Proves the Mail app was executed; timestamps of up to 8 runs |
| SRUM | `C:\Windows\System32\sru\SRUDB.dat` | Network usage per app; proves Mail was actively syncing |
| AmCache | `C:\Windows\appcompat\Programs\Amcache.hve` | First execution time, SHA1 hash of HxOutlook.exe |

## 3. The store.vol ESE Database

This section goes deep on the legacy metadata database. It explains what ESE is, how to open a `.vol` file that most tools refuse to touch, which tables inside it actually carry evidence, and the tools you can use to read it.

### 3.1 What Is ESE?

The Extensible Storage Engine (ESE), also known as JET Blue, is a database engine embedded in Windows. It is the same engine behind Active Directory (`ntds.dit`), Windows Search (`Windows.edb`), Internet Explorer and Edge history, and Windows Mail (`store.vol`). If you have worked any of those artifacts before, the same tooling applies here.

### 3.2 Opening store.vol

The `.vol` extension is not recognized by most ESE viewers, so the standard trick is to copy the file off the system and rename it to `.edb`.

```powershell
# Step 1: copy the file (it is locked while Mail is running)
# Use FTK Imager, OSForensics File System Browser, or a shadow copy
copy "C:\Users\<user>\AppData\Local\Comms\UnistoreDB\store.vol" C:\Case\store.edb

# Step 2: rename .vol to .edb so ESE tools recognize it
ren C:\Case\store.vol store.edb
```

On a live system, `store.vol` is locked by the `UserDataSvc` service. Use a forensic imager (FTK Imager, a Volume Shadow Copy, or raw disk access) to extract it rather than trying to copy it directly.

### 3.3 Key Tables Inside store.vol

Everything of interest in `store.vol` lives in a handful of tables that relate to each other much like a normal relational schema: messages link to their recipients, their attachments, and the folder they sit in.

```mermaid
erDiagram
    Message {
        hex Subject
        hex Body_HTML
        hex SentTime
        hex ReceivedTime
        hex Flags
    }
    Recipient {
        hex EmailAddress
        hex DisplayName
        hex RecipientType
    }
    Attachment {
        hex FileName
        hex FileSize
        hex ContentType
    }
    Contact {
        hex FullName
        hex Email
        hex Phone
    }
    Appointment {
        hex Subject
        hex Location
        hex StartTime
        hex EndTime
    }
    Folders {
        hex FolderName
        hex ParentFolder
        hex MessageCount
    }

    Message ||--o{ Recipient : "has"
    Message ||--o{ Attachment : "has"
    Message }o--|| Folders : "in"
```

| Table | Contents | Forensic Value |
|---|---|---|
| Message | Email bodies (HTML), subjects, timestamps, flags | Core email evidence |
| Recipient | To/CC/BCC addresses per message | Links senders to receivers |
| Contact | Address book entries synced from the account | Contact enumeration |
| Appointment | Calendar entries, meeting details, locations | Timeline and alibi evidence |
| Attachment | Attachment metadata: file names, sizes, types | Maps to physical files in `data\7\` |
| Folders | Folder hierarchy (Inbox, Sent, Drafts, custom) | Organizational context |
| Store | Account configuration, sync state | Which email accounts were configured |

One thing that trips people up: ESE field names in `store.vol` are hexadecimal property tags (for example `0x0037` for subject, `0x1000` for body), not human-readable names. These map to MAPI property IDs. The paper "Navigating the Windows Mail database" (Chivers, 2018) documents the most important mappings.

### 3.4 Tools for store.vol Analysis

Several tools can open an ESE database. The right one depends on whether you want a quick GUI view, a scriptable export, or recovery from a damaged file.

| Tool | Type | Strength |
|---|---|---|
| OSForensics ESEDB Viewer | GUI | Most complete view; shows all tables and fields; recommended |
| NirSoft ESEDatabaseView | GUI | Good for metadata; may not render all email body content |
| Autopsy | GUI (auto) | Extracts some email text via ingest modules; no raw table view |
| ESECarve (Chivers) | CLI | Recovers data from corrupted or partially overwritten databases |
| libesedb + esedbexport | CLI (Linux) | Exports ESE tables to CSV; scriptable for automation |
| python-registry + pyesedb | Python | Fully custom analysis pipelines |

OSForensics workflow:

```
1. Launch OSForensics
2. Navigate to: Internal Tools > ESEDB Viewer
3. File > Open > select store.edb
4. Browse tables: Message, Recipient, Appointment
5. Export rows of interest
```

Linux CLI, export all tables:

```bash
# Install libesedb tools
# esedbexport: exports every table in an ESE database to CSV files
sudo apt install libesedb-utils
esedbexport -t csv store.edb
```

What the `esedbexport` command does:

- `esedbexport` is the CLI tool from the `libesedb-utils` package for exporting ESE database tables.
- `-t csv` sets the output type to CSV, so each table becomes a separate `.csv` file.
- The final argument is the path to the `.edb` file.

## 4. HxStore.hxd Analysis

This section is the practical workflow for the modern store. Because `HxStore.hxd` is compressed but not encrypted, the fastest route to evidence is to extract the readable strings and then filter them for the artifacts you care about.

### 4.1 Extraction Workflow

The overall flow is simple: copy the file off the image, run `strings` to dump readable text into a file, then search that text for the specific items your investigation needs.

```mermaid
flowchart TD
    A["Locate HxStore.hxd<br/>(Packages\...communicationsapps...\LocalState\)"] --> B["Copy file from forensic image<br/>(file is locked on live systems)"]
    B --> C["Run strings to extract readable text"]
    C --> D["Output: hxstore_strings.txt"]
    D --> E{"What are you looking for?"}

    E -->|"Email addresses"| F["grep -Eio email regex"]
    E -->|"IP addresses"| G["grep -Eo IPv4 regex"]
    E -->|"URLs"| H["grep -Eio URL regex"]
    E -->|"Email bodies"| I["grep -A 10 @body"]
    E -->|"Domains"| J["grep -Eio domain regex"]

    F --> K["sort -u for unique results"]
    G --> K
    H --> K
    I --> L["Review message content"]
    J --> K
    K --> M["Correlate with investigation"]
```

### 4.2 Extracting Readable Content with strings

Since `HxStore.hxd` is a binary file with embedded plaintext, the `strings` utility is the fastest way to pull readable data out of it.

On Linux (or a SIFT / REMnux workstation):

```bash
# Extract ASCII strings with a minimum length of 8 characters
strings -a -n 8 HxStore.hxd > hxstore_strings.txt
```

What the `strings` command does:

- `strings` extracts sequences of printable characters from binary files.
- `-a` scans the entire file, not just initialized or loadable sections.
- `-n 8` sets the minimum string length to 8 characters. The default is 4; raising it filters out noise from random byte sequences.

On Windows (Sysinternals):

```powershell
# Using the Sysinternals Strings utility
strings64.exe -n 8 -nobanner HxStore.hxd > hxstore_strings.txt
```

What the `strings64.exe` command does:

- `strings64.exe` is the Sysinternals version of the `strings` utility for 64-bit Windows.
- `-n 8` sets the minimum length to 8 printable characters.
- `-nobanner` suppresses the Sysinternals license and version banner from the output.

### 4.3 Searching Extracted Strings with grep / findstr

Once you have the strings dump, a handful of regex searches pull out the high-value items: email addresses, IPs, URLs, and the message bodies themselves.

Find email addresses:

```bash
grep -E -i -o '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' hxstore_strings.txt | sort -u
```

What the flags do:

- `-E` uses extended regular expressions, so `+` and `{}` work without backslash-escaping.
- `-i` makes matching case-insensitive.
- `-o` prints only the matching text, one match per line.
- `sort -u` sorts the output and removes duplicates (`-u` means unique).

Find IPv4 addresses (references to compromised servers):

```bash
grep -E -o '([0-9]{1,3}\.){3}[0-9]{1,3}' hxstore_strings.txt | sort -u
```

How the regex `([0-9]{1,3}\.){3}[0-9]{1,3}` reads:

```
([0-9]{1,3}\.)   match 1 to 3 digits plus a literal dot (one IP octet + separator)
             {3} repeat the group exactly 3 times
[0-9]{1,3}       match the final octet (no trailing dot)

Example matches: 192.168.1.100, 10.0.0.1, 172.16.50.23
```

Find URLs:

```bash
grep -E -i -o 'https?://[^ "<>]+' hxstore_strings.txt | sort -u
```

Find email bodies using the `@body` marker:

```bash
# The @body marker precedes message content in HxStore.hxd
grep -A 10 '@body' hxstore_strings.txt
```

The `-A 10` flag prints 10 lines after each match, giving you the email body content that follows the `@body` marker.

On Windows with `findstr` (limited regex):

```powershell
# Find IPv4 addresses
findstr /R "[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*" hxstore_strings.txt

# Find email addresses (basic pattern)
findstr /R /I "@.*\.com @.*\.org @.*\.net" hxstore_strings.txt
```

What the `findstr` flags do:

- `/R` treats the search string as a regular expression.
- `/I` makes matching case-insensitive.
- `findstr` regex is very limited compared to `grep -E`. For complex patterns, use PowerShell `Select-String` or WSL.

### 4.4 Advanced: bstrings (Eric Zimmerman)

`bstrings` is a forensic-grade strings tool that automatically detects embedded patterns such as IPs, emails, URLs, file paths, and credit card numbers.

```powershell
bstrings.exe -f HxStore.hxd -o hxstore_bstrings.txt -a --ls 8
```

What the `bstrings` command does:

- `-f` is the input file path.
- `-o` is the output file path.
- `-a` scans all bytes (equivalent to `strings -a`).
- `--ls 8` sets the minimum length of string to extract to 8 characters.
- `--ro` (optional) outputs only lines matching built-in regex patterns.

## 5. Registry Analysis: Proving Program Execution

This section shifts from content to usage. Before you build a case around email content, you need to prove the Mail app was actually run by the suspect. Registry artifacts, UserAssist in particular, establish who ran it, when, and how often.

### 5.1 Why Registry Matters for Mail Forensics

Content tells you what was said, but execution artifacts tell you that the user sat down and used the app. UserAssist captures exactly that: what was launched, when it was last used, how many times, and how long it was in focus.

```mermaid
graph LR
    UA["UserAssist Registry Key"] --> WHAT["WHAT was launched<br/>(HxOutlook.exe)"]
    UA --> WHEN["WHEN it was last used<br/>(FILETIME timestamp)"]
    UA --> HOWMANY["HOW MANY times<br/>(Run Count)"]
    UA --> HOWLONG["HOW LONG in focus<br/>(Focus Time ms)"]
```

### 5.2 UserAssist Overview

UserAssist lives in the per-user `NTUSER.DAT` hive and records GUI-based program launches. Its value names are ROT-13 encoded, which is why they look like gibberish in a raw registry view.

| Property | Detail |
|---|---|
| Hive | `NTUSER.DAT` (per user) |
| Registry path | `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count` |
| What it tracks | GUI program executions (launched via Explorer, Start menu, desktop shortcuts, taskbar) |
| Encoding | Value names are ROT-13 encoded (letter substitution: A to N, B to O, and so on) |
| Data per entry | Program path, run count, focus time, focus count, last execution timestamp |
| Limitation | Does not track command-line executions or record arguments |

Key GUIDs under UserAssist:

| GUID | Tracks |
|---|---|
| `{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}` | Executable files (.exe) and shortcut (.lnk) execution |
| `{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}` | Shortcut files (.lnk) execution (older Windows versions) |

### 5.3 UserAssist Binary Value Structure (Win 7/8/10/11)

Each value under the `Count` subkey is a 72-byte binary blob with a fixed layout. The fields you care about are the run count, the focus time, and the last execution timestamp at the end.

| Offset | Size | Field |
|---|---|---|
| 0x00 | 4 bytes | Session ID |
| 0x04 | 4 bytes | Run Count |
| 0x08 | 4 bytes | Focus Count |
| 0x0C | 4 bytes | Focus Time (milliseconds) |
| 0x10 to 0x3B | 44 bytes | Reserved / padding |
| 0x3C | 8 bytes | Last Execution Time (FILETIME, UTC) |

### 5.4 ROT-13 Encoding Example

UserAssist encodes program paths with ROT-13 to obscure them from casual browsing. The encoding is trivial to reverse, and your tools do it for you, but it helps to see what is actually happening.

```
Encoded (what you see in regedit):
  UkBryvfg\Zvpebfbsg.JvaqbjfPbzzhavpngvbafNccf_8jrxlo3q8oojr

Decoded (actual value):
  HxOutlook\Microsoft.WindowsCommunicationsApps_8wekyb3d8bbwe

ROT-13 mapping: A<->N  B<->O  C<->P ... M<->Z (letters shift by 13)
```

Both RegRipper and Registry Explorer decode ROT-13 automatically, so you never need to do this by hand.

### 5.5 Extracting UserAssist with RegRipper

The workflow is two steps: get the `NTUSER.DAT` hive, then run the `userassist` plugin against it.

Step 1, obtain the NTUSER.DAT hive:

```bash
# From a forensic image (mounted read-only):
cp /mnt/evidence/Users/<username>/NTUSER.DAT /cases/case001/registry/

# From a live system (requires admin privileges):
reg save HKU\<SID> C:\Temp\NTUSER.DAT
```

What the `reg save` command does:

- `reg save` is the Windows built-in command to save a registry hive to a file.
- `HKU\<SID>` is the registry path under `HKEY_USERS` for the target user, identified by their Security Identifier.
- The output is a binary registry hive, identical in format to the on-disk `NTUSER.DAT`.

`NTUSER.DAT` is loaded and locked while the user is logged in. On a live system, use `reg save` or extract it from a Volume Shadow Copy. On a forensic image, copy it directly.

Step 2, run RegRipper with the `userassist` plugin:

```bash
rip.pl -r /cases/case001/registry/NTUSER.DAT -p userassist
```

What the `rip.pl` command does:

- `rip.pl` is the RegRipper CLI script (Perl-based); on Windows the binary is `rip.exe`.
- `-r` is the path to the registry hive file to analyze.
- `-p userassist` runs only the `userassist` plugin, which decodes ROT-13, extracts run count and focus time, and converts the FILETIME timestamp to a human-readable format.

Example output:

```
UserAssist
Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist

{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}
  Microsoft.WindowsCommunicationsApps_8wekyb3d8bbwe!Microsoft.WindowsLive.Mail
    Last Execution Time: 2026-11-15 14:32:07 UTC
    Run Count:           23
    Focus Time:          01:45:12
    Focus Count:         47

  HxCalendarAppImm.exe
    Last Execution Time: 2026-11-14 09:15:33 UTC
    Run Count:           8
    Focus Time:          00:12:45
    Focus Count:         12
```

Process names to search for:

- `HxOutlook.exe` is the Windows Mail / "New Outlook" process.
- `HxCalendarAppImm.exe` is the Calendar companion app.
- `microsoft.windowscommunicationsapps` is the UWP package identifier.

Finding any of these in UserAssist proves the user launched the Mail app through the GUI.

To run a full profile over the whole hive at once:

```bash
rip.pl -r /cases/case001/registry/NTUSER.DAT -f ntuser > ntuser_full_report.txt
```

The `-f` switch runs a full profile, which is a predefined list of all plugins for a specific hive type. The `ntuser` profile covers userassist, recentdocs, typedpaths, typedurls, run, runonce, muicache, shellbags, and dozens more.

### 5.6 UserAssist with Registry Explorer (GUI)

If you prefer a GUI, Eric Zimmerman's Registry Explorer does the same decoding and timestamp conversion automatically.

```
1. Download Registry Explorer: https://ericzimmerman.github.io/
2. Launch RegistryExplorer.exe
3. File > Open hive > select NTUSER.DAT
4. Navigate the tree:
   SOFTWARE > Microsoft > Windows > CurrentVersion > Explorer > UserAssist
5. Registry Explorer automatically:
   decodes ROT-13 encoded names,
   converts FILETIME timestamps to human-readable,
   displays run count, focus time, and focus count
6. Look for entries containing: HxOutlook, HxCalendarAppImm,
   or microsoft.windowscommunicationsapps
```

### 5.7 Other Registry Artifacts Supporting Mail Usage

UserAssist is the strongest single artifact, but several others corroborate mail usage and are worth pulling in the same pass.

| Artifact | Registry Path | What It Shows |
|---|---|---|
| BAM/DAM | `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID>` | Background execution timestamps for Mail sync |
| ShimCache | `SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache` | Proves a binary existed on disk; does not prove execution |
| AmCache | `C:\Windows\appcompat\Programs\Amcache.hve` | First execution time plus SHA1 hash |
| MUICache | `NTUSER.DAT\Software\Classes\Local Settings\MuiCache` | Display name of executed programs |

## 6. Corroborating Evidence

Beyond the registry, two more artifacts are especially useful for proving the Mail app ran and was actively moving data: Prefetch and SRUM. This section shows how to parse them and how they fit together with the registry evidence.

### 6.1 Prefetch Files

Prefetch records program execution, including the last several run times and the files loaded during startup.

```
C:\Windows\Prefetch\HXOUTLOOK.EXE-<HASH>.pf
C:\Windows\Prefetch\HXCALENDARAPPIMM.EXE-<HASH>.pf
```

Parse them with PECmd (Eric Zimmerman):

```powershell
PECmd.exe -f "C:\Windows\Prefetch\HXOUTLOOK.EXE-A1B2C3D4.pf" --csv C:\Case\output
```

What the `PECmd.exe` command does:

- `-f` is the path to a specific `.pf` prefetch file.
- `--csv` outputs parsed data as CSV to the specified directory.
- Prefetch stores the last 8 execution timestamps (Win 8 and later), the run count, and the files and directories referenced during the first 10 seconds of execution.

### 6.2 SRUM (System Resource Usage Monitor)

```
C:\Windows\System32\sru\SRUDB.dat
```

SRUM tracks per-application network bytes sent and received, along with CPU time. For mail forensics this proves the Mail app was actively syncing data over the network, not just sitting open.

### 6.3 Evidence Correlation

No single artifact proves everything. The strength of a mail-usage finding comes from stacking these sources together: once execution is proven, you move on to the content stores with confidence.

```mermaid
graph TD
    subgraph evidence["Corroborating Evidence Sources"]
        UA["UserAssist<br/>Run count + Last run time + Focus time"]
        PF["Prefetch<br/>Last 8 run times + Files loaded"]
        SR["SRUM<br/>Network bytes + CPU time"]
        AM["AmCache<br/>First run time + SHA1 hash"]
        BA["BAM/DAM<br/>Background execution timestamps"]
    end

    UA --> PROOF["Proven: Mail app was used by this user"]
    PF --> PROOF
    SR --> PROOF
    AM --> PROOF
    BA --> PROOF

    PROOF --> CONTENT["Now examine mail content<br/>(store.vol / HxStore.hxd)"]
```

## 7. Complete Forensic Workflow

This section ties the whole process together into two diagrams: a master flowchart that runs from image acquisition to the final report, and a decision tree for quickly working out which storage model a machine uses.

### 7.1 Master Investigation Flowchart

The master flow branches by storage model, runs the registry and prefetch paths in parallel, and then converges everything into a single unified timeline.

```mermaid
flowchart TD
    A["START: Acquire Forensic Image"] --> B["Mount / Extract User Profile"]

    B --> C{"Identify Mail Storage Model"}

    C -->|"Legacy: Comms/Unistore"| D["Path A: Legacy Analysis"]
    C -->|"Modern: HxStore"| E["Path B: Modern Analysis"]
    C -->|"Both present"| BOTH["Analyze BOTH paths"]
    BOTH --> D
    BOTH --> E

    D --> D1["Extract store.vol"]
    D1 --> D2["Rename .vol to .edb"]
    D2 --> D3["Open in ESEDB Viewer"]
    D3 --> D4["Browse Message, Recipient,<br/>Appointment tables"]

    D --> D5["Extract .dat files from data 3"]
    D5 --> D6["Rename .dat to .html"]
    D6 --> D7["Open in browser / grep for keywords"]

    D --> D8["Extract attachments from data 7"]

    E --> E1["Copy HxStore.hxd"]
    E1 --> E2["strings -a -n 8 HxStore.hxd"]
    E2 --> E3["grep for emails, IPs, URLs, @body"]

    B --> F["Path C: Registry Analysis"]
    F --> F1["Extract NTUSER.DAT"]
    F1 --> F2["rip.pl -r NTUSER.DAT -p userassist"]
    F2 --> F3["Confirm HxOutlook.exe<br/>execution + timestamps"]

    B --> G["Path D: Prefetch"]
    G --> G1["PECmd: HXOUTLOOK.EXE pf"]

    D4 --> H["CORRELATE: Build Unified Timeline"]
    D7 --> H
    E3 --> H
    F3 --> H
    G1 --> H
    D8 --> H

    H --> I["Document Findings in Forensic Report"]
```

### 7.2 Decision Tree: Which Storage Model?

Use this early to avoid wasting time. Check for `store.vol` and `HxStore.hxd`, and let their presence or absence tell you which analysis path (or paths) to run.

```mermaid
flowchart TD
    START["Check Windows version + Mail app version"] --> Q1{"Does store.vol exist<br/>in Comms UnistoreDB?"}

    Q1 -->|Yes| Q2{"Does HxStore.hxd exist<br/>in Packages LocalState?"}
    Q1 -->|No| Q3{"Does HxStore.hxd exist?"}

    Q2 -->|Yes| BOTH["BOTH present<br/>Analyze both<br/>store.vol may have empty Message table"]
    Q2 -->|No| LEGACY["LEGACY only<br/>Full Comms/Unistore analysis"]

    Q3 -->|Yes| MODERN["MODERN only<br/>Full HxStore.hxd analysis"]
    Q3 -->|No| NONE["No local mail data<br/>Check if webmail-only<br/>Check browser artifacts instead"]
```

## 8. Real-World Use Cases

The sections above are the mechanics. These five scenarios show how they come together in common investigations, with the exact commands you would run for each.

### 8.1 Data Exfiltration via Email

Scenario: an employee is suspected of emailing proprietary documents to a personal account before resigning.

```mermaid
flowchart LR
    A["1. UserAssist<br/>Confirm Mail was<br/>used heavily in<br/>final weeks"] --> B["2. store.vol<br/>Recipient table<br/>Find personal Gmail<br/>Yahoo addresses"]
    B --> C["3. Attachment table<br/>Identify attached<br/>filenames"]
    C --> D["4. data 7 directory<br/>Recover actual<br/>attachment files"]
    D --> E["5. Cross-reference<br/>with DLP logs and<br/>file access times"]
```

Key commands:

```bash
# 1. Prove heavy Mail usage in the last month
rip.pl -r NTUSER.DAT -p userassist | grep -i "hxoutlook"

# 2. Extract store.vol and search for personal email domains
esedbexport -t csv store.edb
grep -i "gmail.com\|yahoo.com\|hotmail.com" Recipient.csv

# 3. List attachment filenames
grep -i "\.pdf\|\.docx\|\.xlsx\|\.zip\|\.rar" Attachment.csv

# 4. Copy and catalog attachments from data\7\
find /mnt/image/Users/suspect/AppData/Local/Comms/Unistore/data/7/ -type f | \
  xargs file | sort
```

### 8.2 Compromised Server Communication

Scenario: a threat actor used Windows Mail to discuss compromised servers. The goal is to find IP addresses mentioned in the emails.

Key commands:

```bash
# Phase 1: prove Mail was used
rip.pl -r NTUSER.DAT -p userassist | grep -i "hxoutlook\|mail"

# Phase 2: extract HxStore.hxd and find IPs
strings -a -n 8 HxStore.hxd > hxstore_strings.txt
grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' hxstore_strings.txt | sort -u > found_ips.txt

# Phase 3: cross-reference IPs with threat intel
cat found_ips.txt
# Check each IP against VirusTotal, AbuseIPDB, and threat intel feeds

# Phase 4: extract full context around each suspicious IP
while read ip; do
    echo "=== $ip ===" >> ip_context.txt
    grep -B 2 -A 5 "$ip" hxstore_strings.txt >> ip_context.txt
done < found_ips.txt
```

How the `while read` loop works:

- It reads each IP from `found_ips.txt` one line at a time.
- `-B 2` prints 2 lines before the match (context: who sent it, subject).
- `-A 5` prints 5 lines after the match (surrounding message text).
- Output goes to `ip_context.txt` for review.

### 8.3 Deleted Email Recovery

Scenario: a user deleted incriminating emails. The question is whether they can be recovered.

```mermaid
flowchart TD
    DEL["User deleted emails"] --> Q1{"Was store.vol<br/>overwritten?"}
    Q1 -->|"No, file still intact"| R1["Open in ESEDB Viewer<br/>Deleted rows may still<br/>exist in ESE pages"]
    Q1 -->|"Partially"| R2["Use ESECarve<br/>Carve records from<br/>raw ESE pages"]
    Q1 -->|"Fully overwritten"| R3["Check fallback sources"]

    R3 --> FB1["Windows.edb Search Index<br/>Cached email text"]
    R3 --> FB2["wpndatabase.db Notifications<br/>Subject line previews"]
    R3 --> FB3["Volume Shadow Copies<br/>Prior versions of store.vol<br/>or HxStore.hxd"]
    R3 --> FB4["$MFT / $UsnJrnl<br/>File metadata even after deletion"]
    R3 --> FB5["pagefile.sys / hiberfil.sys<br/>Memory remnants"]
```

Key commands:

```bash
# Check for Volume Shadow Copies (may contain an older store.vol)
vssadmin list shadows

# Carve ESE records from a dirty database
python esecarve.py store.edb --output recovered_messages.csv

# Search the Windows Search index for cached mail content
esedbexport -t csv Windows.edb
grep -ril "keyword" *.csv

# Search pagefile for email remnants
strings -a -n 10 pagefile.sys | grep -i "subject:\|from:\|to:" > pagefile_email_hits.txt
```

### 8.4 Timeline Reconstruction

Scenario: build a complete timeline of when the suspect used Windows Mail.

```mermaid
gantt
    title Mail App Usage Timeline (Example)
    dateFormat YYYY-MM-DD

    section Registry
    UserAssist first run           :2026-09-01, 1d
    UserAssist last run            :2026-11-15, 1d

    section Prefetch
    Prefetch run 1                 :2026-09-01, 1d
    Prefetch run 2                 :2026-09-15, 1d
    Prefetch run 3                 :2026-10-01, 1d
    Prefetch last run              :2026-11-15, 1d

    section Email Content
    Earliest email in store.vol    :2026-08-20, 1d
    Latest email in store.vol     :2026-11-14, 1d

    section Network
    SRUM shows Mail network activity:2026-09-01, 76d
```

Key commands:

```bash
# 1. UserAssist timestamps
rip.pl -r NTUSER.DAT -p userassist | grep -A 3 -i "hxoutlook"

# 2. Prefetch timestamps (up to 8 last-run times)
PECmd.exe -f "HXOUTLOOK.EXE-*.pf" --csv timeline_output/

# 3. AmCache, first execution time
rip.pl -r Amcache.hve -p amcache | grep -i "hxoutlook"

# 4. BAM, background execution timestamps
rip.pl -r SYSTEM -p bam | grep -i "hxoutlook\|communicationsapps"

# 5. Super-timeline with plaso (combines all sources)
log2timeline.py /cases/timeline.plaso /mnt/image/
psort.py -o l2tcsv /cases/timeline.plaso -w /cases/timeline.csv
grep -i "hxoutlook\|mail\|unistore\|hxstore" /cases/timeline.csv
```

What the Plaso tools do:

- `log2timeline.py` parses all forensic artifacts from a disk image into a single Plaso storage file.
- `psort.py` sorts and filters that storage, outputting a CSV super-timeline.
- `-o l2tcsv` sets the output format to log2timeline CSV.
- `-w` writes to the specified output file.

### 8.5 Business Email Compromise (BEC) Investigation

Scenario: an attacker compromised a user's email account and sent fraudulent wire-transfer instructions. The goal is to determine which emails the attacker sent.

```mermaid
flowchart TD
    A["1. Establish compromise window<br/>UserAssist + Security.evtx<br/>Event ID 4624 logon times"] --> B["2. Extract Sent-folder messages<br/>from store.vol Message table"]
    B --> C["3. Filter messages within<br/>the compromise window"]
    C --> D["4. Search for financial keywords<br/>wire, transfer, bank, invoice"]
    D --> E["5. Check for mail forwarding rules<br/>in HxStore.hxd<br/>(attacker persistence)"]
    E --> F["6. Cross-reference sender IP<br/>with known attacker infrastructure"]
```

Key commands:

```bash
# 1. Establish the compromise window
rip.pl -r NTUSER.DAT -p userassist | grep -i "hxoutlook"

# 2. Search for financial keywords in email content
grep -i "wire\|transfer\|bank\|payment\|invoice\|urgent" hxstore_strings.txt

# 3. Check for mail forwarding rules (attacker persistence)
strings -a -n 8 HxStore.hxd | grep -i "forward\|redirect\|rule"

# 4. Extract email addresses from the compromise window
grep -Eio '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' hxstore_strings.txt | sort -u
```

## 9. Quick Command Cheat Sheet

A one-stop reference for the commands used throughout this post, grouped by task so you can copy what you need quickly.

Registry analysis:

```bash
# UserAssist only
rip.pl -r NTUSER.DAT -p userassist

# Full NTUSER.DAT profile
rip.pl -r NTUSER.DAT -f ntuser > ntuser_report.txt

# Related plugins
rip.pl -r NTUSER.DAT -p recentdocs       # Recently opened documents
rip.pl -r NTUSER.DAT -p muicache         # Program display names
rip.pl -r NTUSER.DAT -p typedurls        # URLs typed (webmail?)
```

HxStore.hxd extraction:

```bash
# Extract all readable strings
strings -a -n 8 HxStore.hxd > hxstore_strings.txt

# Find email addresses
grep -Eio '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' hxstore_strings.txt | sort -u

# Find IPv4 addresses
grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' hxstore_strings.txt | sort -u

# Find URLs
grep -Eio 'https?://[^ "<>]+' hxstore_strings.txt | sort -u

# Find email bodies
grep -A 10 '@body' hxstore_strings.txt

# Count unique emails found
grep -Eio '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' hxstore_strings.txt | sort -u | wc -l
```

store.vol / ESE analysis:

```bash
# Linux, export all ESE tables to CSV
sudo apt install libesedb-utils
esedbexport -t csv store.edb

# Windows, rename store.vol to store.edb then open in
# OSForensics ESEDB Viewer or NirSoft ESEDatabaseView
```

Email body recovery (data\3\):

```bash
# Batch rename .dat to .html and search
cd /cases/email_bodies/
for f in *.dat; do cp "$f" "${f%.dat}.html"; done
grep -ril "password\|confidential\|secret" *.html
```

Prefetch:

```bash
# Single file
PECmd.exe -f "HXOUTLOOK.EXE-A1B2C3D4.pf" --csv output/

# Entire Prefetch directory
PECmd.exe -d "C:\Windows\Prefetch" --csv output/
```

## 10. Key Takeaways

The points below are the ones worth remembering when you close the case file.

| Point | Detail |
|---|---|
| Two storage models exist | Legacy is `Comms/Unistore` plus `store.vol`; modern is `HxStore.hxd`. Always check both. |
| store.vol is an ESE database | Rename to `.edb`, open with ESE viewers; key tables are Message, Recipient, Appointment. |
| HxStore.hxd is not encrypted | LZ4-compressed blocks with a `Nostromoh` magic header; `strings` extracts readable content. |
| The @body marker | Search for `@body` in extracted strings to locate email message content inside HxStore.hxd. |
| UserAssist proves execution | In `NTUSER.DAT`, look for `HxOutlook.exe`; it is ROT-13 encoded and RegRipper decodes it automatically. |
| Email bodies are HTML | `.dat` files in `data\3\` can be renamed to `.html` and opened directly in a browser. |
| Column names are hex | ESE table fields in store.vol use hex property tags (MAPI IDs), not human-readable names. |
| Always extract locked files forensically | `store.vol` and `HxStore.hxd` are locked on live systems; use FTK Imager or shadow copies. |
| Deleted does not mean gone | ESECarve, the Windows Search index, shadow copies, the pagefile, and the notifications DB are all fallback sources. |

## References

- DarkDefender, [Windows 10 Mail App Forensics](https://darkdefender.medium.com/windows-10-mail-app-forensics-39025f5418d2)
- BoncaldoForensics, [Microsoft HxStore HxD Email Research](https://boncaldoforensics.wordpress.com/2018/12/09/microsoft-hxstore-hxd-email-research/)
- Chivers, H. (2018), Navigating the Windows Mail database, Digital Investigation, Vol. 26, pp. 92 to 99
- Kaspersky / Securelist, [UserAssist: Artifact Forensic Value for Incident Response](https://securelist.com/userassist-artifact-forensic-value-for-incident-response/116911/)
- Eric Zimmerman Tools, [https://ericzimmerman.github.io/](https://ericzimmerman.github.io/)
- RegRipper 3.0, [https://github.com/keydet89/RegRipper3.0](https://github.com/keydet89/RegRipper3.0)
- Binalyze, [Microsoft Mail Collection](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/microsoft-mail)
- OSForensics Forums, [Extracting Windows 10 Mail](https://forums.passmark.com/osforensics-osfmount-osfclone/51182-how-to-extract-the-emails-from-the-windows-10-mail-app)
