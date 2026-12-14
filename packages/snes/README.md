# Pixel OS SNES module

The module packages Snes9x 2002 and a Pixel OS frontend as `prebuilt/snes.pxelf3`. The supported runtime is a single game session shared by the embedded browser UI and HDMI framebuffer: the browser controls the session, and each rendered frame is mirrored to HDMI when a display is available.

## Use

1. Install and enable the `snes` package from Modules.
2. Open the **snes** item under Plugins.
3. Upload a user-provided `.sfc`, `.smc` or `.fig` ROM (up to 8 MiB), then select it from the library.
4. Enable browser audio. Use the keyboard, touch pad, or a browser gamepad. Wired USB controllers supported by Circle map to players 1 and 2; browser gamepads and keyboard/touch also work.
5. Pause, reset, stop, save/load one of four save states, or stop cleanly to flush battery SRAM.

ROMs and saves are kept in `/opt/roms/snes`. The HTTP upload path constrains SNES ROM uploads to that directory and validates the extension and size. Do not upload game ROMs unless you have the rights to use them.

## Runtime boundaries

Snes9x 2002 is single-instance and licensed for personal, non-commercial use only. This module is non-commercial software; it is not cleared for commercial distribution. The browser and HDMI output mirror one session, rather than running independent games. Browser audio is supported; HDMI audio is not connected. Bluetooth pairing is not implemented because Pixel OS has no Bluetooth HID profile service. Wired USB controllers use Circle's existing HID gamepad drivers.

The module is built as a multi-source AArch64 ET_REL object and currently produces a 1.55 MB PXELF3 bundle. Compiled size is not a substitute for game compatibility, live timing, or hardware acceptance.

## Source

The vendored core is from `libretro/snes9x2002`, upstream revision `6ffbf9ef4f0063e1f1b78a40d10c50fc52f2524c`. Original source notices remain in the vendored files. The bundled libretro-common memory stream retains its separate MIT notice.
