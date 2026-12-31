# Offline phone/iPad apps

Two of my apps (the nursing Study App and Yoruba Daily) packaged so they install on a phone or iPad
("Add to Home Screen") and work with no internet after the first open.

## What is in here
- `index.html` - a plain launcher page with two links.
- `study/` and `yoruba/` - one folder per app. Each has the app shell (plain) and a `c/` folder of `.enc` files.
- `tools/make-pwa.py` - the build tool. `tools/pwa-runtime.js` - the code that unlocks and decrypts in the browser.

## Is my content safe in a public repo?
The course and lesson content is **encrypted** (AES-256-GCM, key made from a passphrase with PBKDF2-SHA256,
210,000 rounds). Only the app shell (buttons, layout, code) is readable. File names inside `c/` are hashed so even
the names of your materials are hidden. The passphrase is kept in `C:\Users\akinb\GitHub\_keys\pwa-key.txt`,
outside every repo. Never copy that file into a repo. Anyone who gets the passphrase can read the content, so use
a strong one and do not share it.

## Using it
1. Open the site once online on the device. Type the passphrase once. The app then downloads itself.
   Yoruba Daily is about 48 MB with its recordings (12/31), so do this on Wi-Fi and leave it open for a minute.
2. Add to Home Screen. From then on it opens instantly and offline.
3. Gear button (small, in a corner): **Export progress** makes one file with all your progress; AirDrop it to the
   other device (works with no internet) and use **Import progress** there. Newer answers win; anything that
   cannot be dated asks you replace or skip. **Lock this device** forgets the passphrase on that device.
4. Things that need internet and do not work offline: links to outside websites (podcast, PDFs), and anything
   that needs Claude (uploads, cloud sync between devices). Progress is saved on the device instead.

## Rebuilding after the source apps change
```
pip install cryptography pillow      (once; pillow is only for icons)
python tools/make-pwa.py             (rebuilds both)   or:   python tools/make-pwa.py study
```
Then commit and push the `apps` folder. Devices pick up the new version the next time they are opened online
(close and reopen the app once). Rebuilds reuse the same salt, so unchanged files stay identical and the repo
does not grow. To change the passphrase, edit `pwa-key.txt`, delete `study/meta.json` and `yoruba/meta.json`
(to get a new salt), rebuild, and enter the new passphrase on each device.

## Notes
- The site must be served over https (GitHub Pages is). Paths are all relative, so it works under `/apps/`.
- Both apps share one web address, so keep `study/` and `yoruba/` as they are; each stores its own progress keys.
