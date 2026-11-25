@echo off
echo Stopping Kopied service, GUI server, and launcher loops...
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { ($_.Name -match 'wscript\.exe' -and ($_.CommandLine -match 'launch_kopied\.vbs' -or $_.CommandLine -match 'launch_gui_silent\.vbs')) -or (($_.Name -match 'python' -or $_.Name -match 'py') -and ($_.CommandLine -match 'kopied\.py' -or $_.CommandLine -match 'kopied_gui\.py')) } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
echo Kopied services stopped.
