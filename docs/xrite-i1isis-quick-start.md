# Recording an X-Rite i1iSis: quick start

For owners of an **X-Rite i1iSis** sheet-fed chart reader (i1iSis, i1iSis XL,
i1iSis 2, i1iSis 2 XL) who would like to help
[ChromIQ](https://github.com/itsab1989/ChromIQ) learn how i1Profiler drives
it. Also for an older Mac. This page only puts the pieces together; the
details live in the pages it links to.

> **Honest status.** No real i1iSis has been recorded with either recording
> tool yet, and nothing is promised: whether ChromIQ can ever drive an i1iSis
> itself is a separate question, and the answer may be no. Your recording
> would be the first.

---

## What ChromIQ can already do with an i1iSis today

You can use your i1iSis with ChromIQ **now**, without any recording, through
the **"X-Rite i1iSis charts (beta)"** option:

1. In ChromIQ, **Preferences > Beta**, tick **"X-Rite i1iSis charts (beta)"**,
   confirm, and restart ChromIQ.
2. **Create Chart:** choose **"i1iSis family"** as the instrument, and the
   model width ("i1iSis / i1iSis 2", sheets up to 230 mm, or "XL models", up to
   330 mm). ChromIQ lays the chart out the way i1Profiler 3.8.8 does (the
   black bar, the diamonds at both ends of every row, 6 x 6 mm patches by
   default) and also saves an **i1Profiler test chart file (`.txf`)** in the
   run's `exports` folder. A chart larger than the model can feed is printed
   as pieces on one sheet, to cut and feed one by one.
3. Print the chart from ChromIQ, open the `.txf` in i1Profiler, and **measure
   the sheet in i1Profiler** as usual.
4. Back in ChromIQ, bring the measurement in with **Import Measurement** on
   the Measure tab. ChromIQ checks that every patch is there once, that the
   pages are in the right order and that the colours sit on their own
   patches, before it files anything.

ChromIQ sends nothing to the i1iSis: i1Profiler does the measuring. Nobody on
the ChromIQ team owns an i1iSis, so no real i1iSis has read a ChromIQ chart
yet. **Trying this is as valuable as a recording**: please tell us in a
[new ChromIQ issue](https://github.com/itsab1989/ChromIQ/issues/new) whether
the i1iSis accepted the sheet and whether the import worked. The full
description is in ChromIQ's
[i1iSis chart specification](https://github.com/itsab1989/ChromIQ/blob/master/docs/design/isis_chart_support.md).

ChromIQ itself needs **macOS 13 or newer** for its ready-made download. On an
older Mac, ChromIQ's README describes a way to run it from source.

---

## Which recording tool

There are two, and both are read-only: they never send anything to the
i1iSis and upload nothing.

| Tool | For the i1iSis |
|---|---|
| **[chromiq-i1io-probe](https://github.com/itsab1989/chromiq-i1io-probe)** (the X-Rite tool, 1.6 and newer) | **Use this one first.** It has an i1iSis session of its own (`--isis`), knows the i1iSis by its USB id (0971:2006) and keeps only its traffic. This repository's README also asks X-Rite owners to use it for now. |
| **this tool**, `chromiq-instrument-probe` | The sheet-fed list, `--type sheetfed` ([scenarios](scenarios/sheetfed.md)). It works for any sheet-fed reader and replaces the serial numbers it can find. Use it if the X-Rite tool does not work for you, or to add the blocks it does not have. |

The steps below follow the X-Rite tool's i1iSis session.

---

## Which computer

A recording needs a computer that can **listen to USB**, plus i1Profiler for
your i1iSis.

- **Windows 10 or 11 with an Intel or AMD processor: the easiest way.**
  Install the free [Wireshark](https://www.wireshark.org) and tick **"Install
  USBPcap"** on its "USB Capture" page. Restart, plug the i1iSis in after the
  restart, and start the tool with **Run as administrator**. On Windows 11
  25H2, X-Rite says to use i1Profiler 3.8.8 or newer for the i1iSis.
- **Windows on ARM** (also a Windows virtual machine on an Apple Silicon Mac):
  **not possible**. USBPcap has no ARM driver.
- **A Mac: only with System Integrity Protection (SIP) fully switched off.**
  macOS's own `tcpdump` can record USB only then; there is no other software
  way we know of. Please switch SIP off only for the recording and on again
  straight after. Both READMEs give the exact steps, for
  [this tool](../README.md#macos-usb-honestly) and for
  [the X-Rite tool](https://github.com/itsab1989/chromiq-i1io-probe#on-a-mac).
  Also honest: one report saw recordings with every data byte zero on an
  Apple Silicon Mac, and one says the recording interfaces (`XHC...`) did not
  appear on macOS 15.6 even with SIP off. The tools check for both and tell
  you. On an Intel Mac the interface is usually `XHC20`.
- **Linux:** only with i1Profiler in a Windows virtual machine that the i1iSis
  is passed through to (i1Profiler does not run on Linux).

### On an older Mac

- **The ready-made downloads** (`chromiq-io-probe-macos`, and this tool's
  `chromiq-instrument-probe-macos`) are one universal file for Intel and Apple
  Silicon, built with Python 3.12. Read from the file's own headers (this
  tool's 2.0.1): the Intel part asks for **macOS 10.13 High Sierra or newer**,
  the Apple Silicon part for macOS 11. Neither has been tried on an old Mac
  yet. The downloads are not code-signed: on macOS 14 and older, right-click
  the file, choose **Open**, then **Open** again; or in Terminal run
  `chmod +x` on the file, then `xattr -d com.apple.quarantine` on it, then
  start it.
- **From source**, if the download does not start: both tools are plain
  Python, **standard library only**, and need **Python 3.8 or newer**, nothing
  else. On macOS 10.15 and newer, `xcode-select --install` gives you Apple's
  `python3` (we checked that this tool runs with Apple's Python 3.9). On macOS
  10.13 or 10.14, install a Python 3.8 or newer from
  [python.org](https://www.python.org/downloads/macos/). Then, in the tool's
  folder: `python3 chromiq_io_probe.py --isis` (X-Rite tool) or
  `python3 instrument_probe.py --type sheetfed` (this tool).
- `tcpdump` and `csrutil`, which the recording uses, are part of every macOS.

---

## Before you start

- **Switch the i1iSis on first, then plug in its USB cable.** X-Rite's notes
  for i1Profiler 3.8.8 say i1Profiler does not see the i1iSis otherwise.
- Unplug every other USB device you can do without (disks, memory sticks,
  phones, printers, card readers), from the computer or at least from the same
  hub. A keyboard and a mouse may stay.
- One printed **chart page made for the i1iSis**, from i1Profiler (its colours
  do not matter for the recording). In i1Profiler's printer profiling part,
  on the test chart page, i1Profiler lays it out for the i1iSis when the
  i1iSis is plugged in; its ready-made charts for the i1iSis end in "i1iSis"
  ("i1iSis XL" for the XL). A one-page chart on normal 80 g/m² paper is
  easiest. Have that chart open in i1Profiler.
- **One plain sheet** of the same paper and size.
- About **15 to 20 minutes**.

On a Mac, `--capture-setup` (X-Rite tool) says whether this Mac can record
USB right now, and how, without changing anything.

---

## The steps in i1Profiler

In every step: press Enter in the tool's window, do the step in i1Profiler,
then come back and type `e` and Enter. After each step, a short note: what you
did, what i1Profiler showed, the i1iSis's light, and **how the page moved**
(in, out, back and forth, sounds). The notes matter as much as the recording.

1. **Start i1Profiler and leave it idle.** i1Profiler closed, the i1iSis on and
   connected, no page in it. Start i1Profiler, wait until it has found the
   i1iSis, then wait about 10 seconds.
2. **Ready for a page, without feeding.** On i1Profiler's measuring page, with
   Single scan, click Measure (or Start Measurement). Wait until the i1iSis is
   ready (its light blinks green), then about 10 seconds more.
3. **Feed one page, single scan.** Feed page 1 as usual, along the left-hand
   guide, and wait until it has come out and i1Profiler shows it as measured.
   **Save the measurement** and send that file with the zip.
4. **The same page, dual scan** (M0 and M2; on the i1iSis 2 also M1), if
   i1Profiler offers it. Otherwise skip it.
5. **The same page, fed a few millimetres crooked**, never forced. Skip it if
   you would rather not.
6. **The plain sheet**, fed like a chart page, so that it fails on purpose;
   then do what i1Profiler asks. Skip it if you would rather not.

Left out on purpose: paper jams, switching the i1iSis off during a step, and
anything that could harm it. **X-Rite's manual always wins** over these steps.

With this tool instead (`--type sheetfed --short`), the short set is: switch
on and start the program, calibrate, one page to the end and saved, a plain
sheet instead of a chart, the program ended by force while a page is read,
and a few questions. Its full list adds cancelling a page, every reading
mode, the eject controls, five idle minutes, a pulled cable and closing the
program ([all of it](scenarios/sheetfed.md)).

---

## The privacy pass, before you send

The tool makes one file next to itself, **`SEND-THIS-<date>.zip`**. Before
you send it:

- **What is in it, honestly:** the USB conversation with the i1iSis only, your
  notes, dates and times, the colour values measured from your chart page,
  and a report of your system. The conversation **very likely holds the
  i1iSis's serial number and factory calibration data**, as for every X-Rite
  instrument we know: the X-Rite tool keeps them in the recording; this tool
  replaces the serial numbers it can find, but not one the instrument sends
  in its own binary format. Both replace your user name and home folder.
- **With this tool:** run
  `python3 instrument_probe.py --check SEND-THIS-<date>.zip` (or the download
  with `--check`). It lists every readable text in the zip and anything that
  is not your instrument. Read the list. To hide a text, make the zip again
  with `--remake probe-session-<date> --hide "that text"`.
- **With the X-Rite tool:** open the zip and read its report file and notes
  yourself before sending.
- **On a Mac: switch SIP back on** (`csrutil enable` from the startup
  options), then check with `csrutil status` in Terminal: it must say
  "enabled".

---

## How to send it

Open a [new issue in the ChromIQ repository](https://github.com/itsab1989/ChromIQ/issues/new),
title it for example **"Recording: X-Rite i1iSis XL"**, and attach the zip and
the measurement file(s) i1Profiler saved. Please also say which i1iSis it is,
the i1Profiler version and your system. (Issue 129 is for the i1iO table
only.)

An issue is public. If you would rather not post your instrument's serial
number in public, say so in the issue without attaching the zip, and we will
find a private way.

Thank you. A first recording of an i1iSis is something nobody outside X-Rite
has described yet.
