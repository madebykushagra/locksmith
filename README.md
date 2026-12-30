# Locksmith

A folder that asks for your password. What's inside is stored encrypted.

> **Disclaimer:** this app is not fully tested. Try it on copies of your files first, keep a separate backup, and use it at your own risk.

## Download

[Get the latest version](https://github.com/madebykushagra/locksmith/releases/latest). Windows may warn that the app is unrecognised because it isn't code-signed: choose **More info**, then **Run anyway**. You also need [WinFsp](https://winfsp.dev) installed.

## What you need

- Windows with [WinFsp](https://winfsp.dev) installed
- A `D:` drive

## Setting it up

1. Install [WinFsp](https://winfsp.dev).
2. Download `Locksmith.exe` and run it.
3. Choose a master password, then write down the recovery key.
4. Right-click the lock icon near the clock and choose **Protect a folder...**. Pick a folder on `D:`. **Nothing is protected until you do this.**
5. Your old files stay readable in a folder ending in `(unencrypted backup)`. Check the locked folder, then delete that backup with Shift+Delete.

The encrypted copy lives in `D:\stuff\LocksmithData`.

## Please read this

- **Never delete `LocksmithData`.** That is where your files really are.
- **Save your recovery key.** Without it and your password, your files are gone for good.
- An unlocked folder is held in memory, with a limit of 500 MB and 900 items.

## For developers

With Python 3.11, run `build.bat`. It copies the app to `D:\stuff\Locksmith`. To store encrypted data elsewhere, edit `DATA` at the top of `locksmith.py`.

## Credits

Uses WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos: https://github.com/winfsp/winfsp

---

*Made by Kushagra*
