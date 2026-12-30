# Locksmith

A folder that asks for your password. What's inside is stored encrypted.

## What you need

- Windows with [WinFsp](https://winfsp.dev) installed
- Python 3.11
- A `D:` drive

## Setting it up

Run `build.bat`. It installs what's needed, builds `Locksmith.exe` and puts it in `D:\stuff\Locksmith`.

Your folder is `D:\stuff\Private`, and the encrypted copy lives in `D:\stuff\LocksmithData`. To use other places, edit the two paths at the top of `locksmith.py` and the one in `build.bat`.

## Please read this

- **Never delete `LocksmithData`.** That is where your files really are.
- **Save your recovery key.** Without it and your password, your files are gone for good.
- An unlocked folder is held in memory, with a limit of 500 MB and 900 items.

---

*Made by Kushagra*
