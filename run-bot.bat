@echo off
cd /d "%~dp0"
python -m pip install -q aiohttp discord.py
python bot.py
pause
