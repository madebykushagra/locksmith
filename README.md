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

Your folder is `D:\stuff\Private`, and the encrypted copy lives in `D:\stuff\LocksmithData`.

## Please read this

- **Never delete `LocksmithData`.** That is where your files really are.
- **Save your recovery key.** Without it and your password, your files are gone for good.
- An unlocked folder is held in memory, with a limit of 500 MB and 900 items.

## For developers

With Python 3.11, run `build.bat`. To use other folders, edit the two paths at the top of `locksmith.py`, and the one in `build.bat`.

## Credits

Uses WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos: https://github.com/winfsp/winfsp

---

*Made by Kushagra*
