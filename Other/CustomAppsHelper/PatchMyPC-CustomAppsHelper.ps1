<#
.SYNOPSIS
    Grab Installation Information from the registry to determine properties for Patch My PC Custom Apps
.DESCRIPTION
    This script is useful if you need to grab application information when creating EXE-based apps in Patch My PC Custom Apps. 

    One To use this script, install the targeted app on an endpoint, run the script, then select the newly installed software from the list and click "OK".
    The script will output the following information (note that these are all best-guesses and may need to be adjusted):
        AppName - suggested name for the application
        Architecture - Application Architecture (32 or 64-bit)
        InstalledAppName - The "Apps & Features" name with wildcards included for proper detection
        Version - Application version number
        InstallContext - Application Install Context (System or User)
        PotentialConflictingProcesses - List of the exe's in the installtion target directory

.EXAMPLE
    PS C:\> PatchMyPC-CustomAppsHelper.ps1
    
    Displays a list of installed software and will provide relevant info for Patch My PC Custom Apps
    If Out-GridView is unavailable (e.g. Windows Sandbox), a numbered list is shown in the console instead.

.EXAMPLE
    PS C:\> PatchMyPC-CustomAppsHelper.ps1 -OutputPath C:\Temp

    Also saves the results as JSON to C:\Temp\<AppName>.txt

.PARAMETER OutputPath
    Optional folder to save the results to. The file is named after the suggested AppName. Defaults to the script's folder, but nothing is saved unless the parameter is specified.
#>

param (
	[string]$OutputPath = $PSScriptRoot
)

$Apps = (Get-ChildItem HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\, HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\, HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\, HKCU:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\ -ErrorAction SilentlyContinue | Get-ItemProperty | Select-Object DisplayName, DisplayVersion, Version, WindowsInstaller, SystemComponent, UninstallString, QuietUninstallString, Publisher, URLInfoAbout, InstallLocation, InstallSource, PSPath) | Where-Object { -not([System.String]::IsNullOrEmpty($_.DisplayName)) }
$SortedApps = @($Apps | Sort-Object WindowsInstaller, DisplayName, SystemComponent)

try {
	# Out-GridView fails when Microsoft.PowerShell.GraphicalHost is missing (e.g. Windows Sandbox, Server Core)
	$SelectedApp = $SortedApps | Out-GridView -Title "Select Application" -OutputMode Single -ErrorAction Stop | Select-Object -First 1
}
catch {
	Write-Warning "Out-GridView is unavailable. Falling back to console selection."
	$NameWidth = ($SortedApps.DisplayName | Measure-Object -Property Length -Maximum).Maximum
	for ($i = 0; $i -lt $SortedApps.Count; $i++) {
		Write-Host ("[{0}] {1} | {2}" -f ($i + 1), $SortedApps[$i].DisplayName.PadRight($NameWidth), $SortedApps[$i].DisplayVersion)
	}
	$SelectedApp = $null
	$Choice = Read-Host "Enter the number of the application (blank to cancel)"
	$Index = 0
	if ([int]::TryParse($Choice, [ref]$Index) -and $Index -ge 1 -and $Index -le $SortedApps.Count) {
		$SelectedApp = $SortedApps[$Index - 1]
	}
}

if ($SelectedApp) {
	$SelectedApp.DisplayName -match '(?:(\d+)\.)?(?:(\d+)\.)?(?:(\d+)\.\d+)' | Out-Null
	if ($Matches) {
		$version = $Matches[0]
		$DisplayNameNew = ($SelectedApp.DisplayName).Replace($version, '%')
	}
	else {
		$DisplayNameNew = $SelectedApp.DisplayName
	}

	if ($SelectedApp.PSPath -like "*WOW6432Node*") {
		$Architecture = "32-bit"
	}
	elseif (($SelectedApp.PSPath -notlike "*WOW6432Node*") -and ([IntPtr]::Size -eq 4)) {
		$Architecture = "32-bit"
	}
	else {
		$Architecture = "64-bit"
	}

	if ($SelectedApp.PSPath -like "*HKEY_LOCAL_MACHINE*") {
		$InstallContext = "System"
	}
	else {
		$InstallContext = "User"
	}

	# Some installers write InstallLocation wrapped in literal quotes, which breaks Get-ChildItem
	$ConflictingProcesses = (Get-ChildItem ($SelectedApp.InstallLocation -replace '"') -Include "*.exe" -Recurse -ErrorAction SilentlyContinue).Name

	$DetectionInfo = [PSCustomObject]@{
		AppName                       = $($DisplayNameNew.Replace('%', '').Replace('  ', ' ').trim())
		Publisher                     = $SelectedApp.Publisher
		Architecture                  = $Architecture
		InstalledAppName              = $DisplayNameNew
		Version                       = $SelectedApp.DisplayVersion
		InstallContext                = $InstallContext
		PotentialConflictingProcesses = $($ConflictingProcesses -join ",")
	}
	$DetectionInfo
	if ($PSBoundParameters.ContainsKey('OutputPath')) {
		$FilePath = Join-Path $OutputPath "$($DetectionInfo.AppName).txt"
		$DetectionInfo | ConvertTo-Json | Out-File -FilePath $FilePath -Encoding oem -Force
		Write-Output "Results saved to $FilePath"
	}
} else {
	Write-Output "No App Selected. Exiting."
}
