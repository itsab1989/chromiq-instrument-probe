# Scenarios: Short trial with an instrument that already works

<!-- Generated from chromiq_probe/sessions/trial.json by tools/make_scenarios.py. Edit the JSON file, not this page. -->

Three short blocks with any USB instrument you already use, for example an i1Pro. It shows whether the recording works on your computer, before a new instrument arrives.

**3 blocks, about 3 minutes in all.**

## What this list is built on: our best reasoning

Real sessions with the earlier X-Rite recording tool on Windows showed that the computer is what goes wrong first: the recorder was not attached to the instrument, or a window had no administrator rights. These three blocks find that out in five minutes. The blocks themselves have not been tried with a real instrument yet.

If your program offers something this list misses, please tell us in the GitHub issue where you send your recording: that is how these lists get better.

## Before you start

- The instrument, plugged in, and its calibration tile.
- The program you normally measure with, closed for now.
- One printed chart that this program can read.

**The maker's manual wins.** If a block contradicts what the maker's manual says about handling your instrument, follow the manual and skip the block.

## All blocks, in the order of one sitting

You can stop after any block: everything you finished goes into the zip, and the zip says which blocks were recorded and which were skipped.

### T01. Start the measuring program

*Priority: essential. About 1 min. Label: `start`.*

1. Leave the instrument plugged in.
2. Start the measuring program.
3. Wait until it shows the instrument as connected, then wait 10 seconds more.

**Why we need it:** This shows that the recorder hears the instrument at all.

### T02. Calibrate

*Priority: essential. About 1 min. Label: `calibrate`.*

1. Calibrate the instrument on its tile, as you always do.
2. Wait until the program says it is done.

**Why we need it:** This shows that commands and answers both arrive, in the right order.

### T03. Read one row

*Priority: essential. About 1 min. Label: `strip`.*

1. Read one row of the chart, as you always do.
2. Wait until the program has accepted it.

**Why we need it:** A row sends by far the most data, so this shows that nothing gets lost.

## Checklist (one page)

- [ ] **T01** Start the measuring program (essential, 1 min)
- [ ] **T02** Calibrate (essential, 1 min)
- [ ] **T03** Read one row (essential, 1 min)
- [ ] Ran `--check` on the zip and read what it shows
