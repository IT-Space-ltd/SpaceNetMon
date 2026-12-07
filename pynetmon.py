#!/usr/bin/env python3
"""PyNetMon launcher. pip install psutil customtkinter pystray pillow plyer
Run:  python3 pynetmon.py        (sudo for all processes / packet capture)"""
from pynetmon.app import App

if __name__ == "__main__":
    App().mainloop()
