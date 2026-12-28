# MAC10 / Dock: owner decision (2026-12-28)

Keep the current behaviour for 2.0.0: the Dock icon stays visible while the window is hidden to the tray. No LSUIElement, no activation-policy switching. Extend WM02 item M-01-dock with two checks: clicking the Dock icon with the window hidden brings the window back, and launching the app again while it runs brings the existing window to the front.
