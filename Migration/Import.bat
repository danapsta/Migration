@echo off
REM Compatibility shim for the v1 double-click workflow: Import = menu option 3 (run import steps).
REM Build the plan first with menu option 2 (New-MigrationArtifacts).
call "%~dp0Start-Migration.bat" 3
