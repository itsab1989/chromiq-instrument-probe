# Scenarios: Handheld instrument for single patches and rows, short list

<!-- Generated from chromiq_probe/sessions/patchrow.json by tools/make_scenarios.py. Edit the JSON file, not this page. -->

Eight short blocks with the maker's own program, for a handheld instrument with a white tile and one button that reads single patches and whole rows.

**8 blocks, about 14 minutes in all.**

## What this list is built on: our best reasoning

This list is our best reasoning. Nobody has recorded an instrument with it yet. If your program works differently, please do what comes closest and say so in the note.

If your program offers something this list misses, please tell us in the GitHub issue where you send your recording: that is how these lists get better.

## Before you start

- The maker's program is installed, activated and has worked at least once. Please never type a serial number, licence code or password while a block records.
- A chart with large patches that the program can read in rows is printed, and it has dried for at least 15 minutes.
- If the program shows a lesson about reading rows, watch it once before you begin, so that it does not come up during a recording.
- The white tile is clean, and the instrument is plugged straight into the computer, not into a hub.
- The program is closed for now. Unplug USB disks, sticks and phones; a keyboard and a mouse may stay.

**The maker's manual wins.** If a block contradicts what the maker's manual says about handling your instrument, follow the manual and skip the block.

## All blocks, in the order of one sitting

You can stop after any block: everything you finished goes into the zip, and the zip says which blocks were recorded and which were skipped.

### S01. Start the program with the instrument connected

*Priority: essential. About 2 min. Label: `connect`.*

1. Leave the instrument plugged in and standing on its white tile.
2. Start the program and choose to make a printer profile.
3. Go on (you need not print again) until the program asks you to calibrate. Do not calibrate yet.
4. Wait 10 seconds more.

**Why we need it:** This is where the program asks the instrument who it is and reads its settings.

### S02. Calibrate on the white tile

*Priority: essential. About 1 min. Label: `calibrate`.*

1. Check that the instrument sits properly on its white tile.
2. Press the button on the instrument once.
3. Wait until the program says the calibration is done.

**Why we need it:** Every reading is worked out from the white tile, so this command comes before all others.

### S03. Three known patches, one at a time

*Priority: essential. About 3 min. Label: `patches`.*

1. Go to the page where the patches are read. Give the measurement a name if the program asks for one.
2. Choose to read single patches instead of rows.
3. Put the instrument on a black patch and press its button once. Wait 5 seconds.
4. The same on a white patch. Wait 5 seconds.
5. The same on a red patch.

**What to note:** Which patches did you read, in which order? Their names on the chart are enough.

**Why we need it:** We know what black, white and red must look like, so we can find out which bytes are the colour.

### S04. One row, slowly

*Priority: essential. About 2 min. Label: `strip-slow`.*

1. Choose to read rows again, and choose row 2.
2. Put the instrument on the first patch of row 2 and press its button once.
3. Slide it to the right slowly and evenly, about 1 second for each patch, to the end of the row.
4. Wait until the program reacts.

**What to note:** Did the program take the row? How many patches did it click for?

**Why we need it:** This shows how a row starts, how the instrument notices each new patch, and how a row ends.

### S05. One row, much too fast

*Priority: essential. About 2 min. Label: `strip-fast`.*

1. Choose row 3, put the instrument on its first patch and press the button once.
2. Slide it to the end of the row in about 1 second. It is meant to go wrong.
3. Wait until the program reacts, and close its message if there is one.

**What to note:** What did the program show or say?

**Why we need it:** We must know what a failed row looks like, so that it is never taken for a good one.

### S06. Read the same row again

*Priority: essential. About 2 min. Label: `re-read`.*

1. Choose row 3 again, put the instrument on its first patch and press the button once.
2. Slide it to the end of the row at your normal speed.
3. Wait until the program reacts.

**Why we need it:** This shows how a row is repeated after a mistake, and a normal speed beside slow and fast.

### S07. Press the button without a chart

*Priority: essential. About 1 min. Label: `button`.*

1. Close the page where the patches are read, and save if the program asks.
2. Put the instrument on a plain white sheet of paper.
3. Press its button once, wait 5 seconds, and press it once more. Nothing may happen in the program: that is fine.

**Why we need it:** This shows the button's own message, without a measurement around it.

### S08. Quit the program

*Priority: essential. About 1 min. Label: `quit`.*

1. Quit the program the normal way.
2. Wait 10 seconds before you end this block.

**Why we need it:** This shows whether the program says goodbye to the instrument or simply stops.

## Checklist (one page)

- [ ] **S01** Start the program with the instrument connected (essential, 2 min)
- [ ] **S02** Calibrate on the white tile (essential, 1 min)
- [ ] **S03** Three known patches, one at a time (essential, 3 min)
- [ ] **S04** One row, slowly (essential, 2 min)
- [ ] **S05** One row, much too fast (essential, 2 min)
- [ ] **S06** Read the same row again (essential, 2 min)
- [ ] **S07** Press the button without a chart (essential, 1 min)
- [ ] **S08** Quit the program (essential, 1 min)
- [ ] Saved measurement files from the program, named in the notes
- [ ] Ran `--check` on the zip and read what it shows
