<#
.SYNOPSIS
This script downloads application inventory data from Microsoft Graph, matches it against a list of supported products from Patch My PC, and outputs the results in specified formats (CSV or JSON).

Created on:   2024-10-04
Updated On:   2026-12-07
Created by:   Ben Whitmore @PatchMyPC
Filename:     Get-PMPCFoundApps.ps1

.DESCRIPTION

The script performs the following tasks:
1. Defines parameters for saving paths, authentication, and format choices.
2. Downloads and parses the Patch My PC Supported Products XML.
3. Connects to Microsoft Graph and requests the application inventory report (Windows and macOS), and a managed device count when -IncludeROI is used.
4. Matches applications against supported products based on specified inclusion and exclusion patterns.
5. Outputs matched and unmatched application results to specified file formats.
6. Optionally (with -IncludeROI) calculates the ROI and estimated cost based on matched applications and device counts.

Each discovered app is matched once. Several Patch My PC products can share the same name pattern (for example the EXE, MSI and per-user versions of an app), and inventory can't tell them apart.
In that case the app is listed against all of those products together (separated by " | ") and counted once. Products with a version pattern only match apps whose version fits it.

Windows and macOS apps are both reported, with a Platform column you can filter on.
macOS apps are only matched against products that Patch My PC also supports on macOS (those with a MacOSApp entry in the SupportedProducts XML).
The catalog's name patterns are written for Windows display names, so a macOS app whose name differs from the Windows one won't be found.
macOS matches show the product name without installer details (for example 'Google Chrome') and have no product Id.

Every output file includes device counts: TotalDevices in the summary files, and DeviceName (AppInvRawData) or DeviceCount (AppInvAggregate) in the detailed ones.
TotalInstances is the number of report rows: versions for AppInvAggregate, or device and version pairs for AppInvRawData.

Output files saved to SavePath:
- SupportedApps     One row per matched Patch My PC product and platform, with device counts
- MatchedApps       Every app that matched a Patch My PC product
- UnSupportedApps   One row per unmatched app name and platform, with device counts
- UnmatchedApps     Every app that did not match
- <ReportName>_<id> The raw Intune report, kept so it can be reused with -UseExistingAppReportData

By default, the script writes a summary table to the console showing each matched product and the number of instances found.  
If you would like to see additional detail (such as the matched name/version patterns and the specific app names/versions detected), run the script with the **-DetailedOutput** switch.
The console gets busy! It's best to run the terminal window full screen to see the detailed output properly.

Requires the following modules:
- Microsoft.Graph.Authentication

Requires the following permissions:
- DeviceManagementApps.Read.All, DeviceManagementManagedDevices.Read.All

---------------------------------------------------------------------------------
LEGAL DISCLAIMER

The PowerShell script provided is shared with the community as-is.
The author and co-author(s) make no warranties or guarantees regarding its functionality, reliability, or suitability for any specific purpose.
Please note that the script may need to be modified or adapted to fit your specific environment or requirements.
It is recommended to thoroughly test the script in a non-production environment before using it in a live or critical system.
The author and co-author(s) cannot be held responsible for any damages, losses, or adverse effects that may arise from the use of this script.
You assume all risks and responsibilities associated with its usage.
---------------------------------------------------------------------------------

.PARAMETER SavePath
The directory path where report files will be saved. Default is set to the TEMP directory.

.PARAMETER FormatChoice
The format for output files, either 'csv' or 'json'. Default is 'csv'.

.PARAMETER EndpointVersion
The version of the Microsoft Graph API to use, either 'v1.0' or 'beta'. Default is 'beta'.

.PARAMETER GraphScopes
The Microsoft Graph scopes required for the script to run when using the delegated authentication flow. Default is "DeviceManagementApps.Read.All, DeviceManagementManagedDevices.Read.All".

.PARAMETER TenantId
The Tenant ID for the Azure AD tenant.

.PARAMETER ClientId
The Client ID for the Azure AD application.

.PARAMETER CertThumbprint
The thumbprint of the certificate used for authentication.

.PARAMETER ClientSecret
The client secret for the Azure AD application.

.PARAMETER AuthFlow
The authentication flow to use, either 'ApplicationCertificate', 'ApplicationClientSecret', or 'Delegated'. Default is 'Delegated'.

.PARAMETER ReportingEndpointReportName
The name of the report to request from Microsoft Graph. Accepts 'AppInvRawData' or 'AppInvAggregate'. Default is 'AppInvAggregate'.

.PARAMETER AppInvRawData_Filter
The filter to apply when requesting the AppInvRawData report. Default is no filter, so Windows and macOS apps are both included.
Use "Platform eq 'Windows'" to only include Windows apps.

.PARAMETER AppInvRawData_SelectedProperties
An array of selected properties to include in the AppInvRawData report. Defaults to:
- ApplicationKey
- ApplicationName
- ApplicationVersion
- DeviceName
- OSVersion
- Platform
- EmailAddress

.PARAMETER AppInvAggregate_SelectedProperties
An array of selected properties to include in the AppInvAggregate report. Defaults to:
- ApplicationKey
- ApplicationName
- ApplicationPublisher
- ApplicationVersion
- DeviceCount
- Platform

.PARAMETER AppNameExclusions
An array of application name patterns to exclude from the matching process. Default includes common Microsoft applications.

.PARAMETER XmlUrl
The URL for the Patch My PC Supported Products XML file. Default is set to the official URL.

.PARAMETER UseExistingAppReportData
A switch to reuse the newest existing application inventory data file in SavePath without asking. If none is found, a new report is requested. Default is $false.

.PARAMETER NoPrompt
A switch to run without interactive prompts. An existing inventory data file is only reused if -UseExistingAppReportData is set, and Graph is disconnected at the end.
This is turned on automatically for the ApplicationCertificate and ApplicationClientSecret authentication flows. Default is $false.

.PARAMETER ReportTimeoutMinutes
How long to wait for Intune to finish generating the report before giving up. Default is 60 minutes.
The script also stops straight away if Intune reports that the export job failed.

.PARAMETER IncludeROI
A switch to calculate and display the ROI (estimated time and cost saving) and estimated subscription quotes. Default is $false.
When not set, the script only reports which applications Patch My PC can patch, and skips the Intune device count lookup.
All ROI_* parameters are ignored unless this switch is set.

.PARAMETER ROI_AverageAppsPerYear
The average number of updates per application per year, used in ROI calculation. Default is 8.

.PARAMETER ROI_AverageHoursPerApp
The average number of hours spent per application for packaging, testing, etc. Default is 4 hours.

.PARAMETER ROI_AverageCostPerHour
The average cost per hour of time spent on packaging or testing applications. Default is 100 USD.

.PARAMETER ROI_Currency
The currency label used for the ROI calculation. Default is "USD".
This only changes the label; no conversion is done. If you change it, also pass ROI_AverageCostPerHour and the ROI_Quote* values in that currency.

.PARAMETER ROI_SKU1
The name of the first Patch My PC SKU used in ROI calculation. Default is "Enterprise Premium".

.PARAMETER ROI_SKU2
The name of the second Patch My PC SKU used in ROI calculation. Default is "Enterprise Plus".

.PARAMETER ROI_Quote1
The minimum yearly starting price for the first SKU (covers up to 1,000 devices). Default is 5000.

.PARAMETER ROI_Quote1_Device
The quote per device for the first SKU. Default is 5.

.PARAMETER ROI_Quote2
The minimum yearly starting price for the second SKU (covers up to 1,000 devices). Default is 3500.

.PARAMETER ROI_Quote2_Device
The quote per device for the second SKU. Default is 3.5.

.PARAMETER IgnorePrefixes
An array of prefixes to ignore when cleaning application names. Default is an empty array.

.PARAMETER DisplayNameHasNoSpaces
A boolean value to indicate whether the display name of the application has no spaces. Default is $false.

.PARAMETER DetailedOutput
A switch to indicate whether to include detailed output in the results. Default is $false.

.EXAMPLE
.\Get-PMPCFoundApps.ps1

This command runs the script using the current user's TEMP directory for saving output $env:TEMP\IntuneReports, requesting the results in CSV format and using the delegated authentication flow.

.EXAMPLE
.\Get-PMPCFoundApps.ps1 -SavePath "C:\Reports" -FormatChoice "json" -TenantId "your-tenant-id" -ClientId "your-client-id" -CertThumbprint "your-cert-thumbprint" -AuthFlow "ApplicationCertificate"

This command runs the script, saving the output as a JSON file in "C:\Reports" using the specified tenant ID, client ID, and certificate thumbprint for authentication.

.EXAMPLE
.\Get-PMPCFoundApps.ps1 -IncludeROI

This command runs the script as in the first example and also shows the ROI calculation and estimated subscription quotes.

.EXAMPLE
.\Get-PMPCFoundApps.ps1 -IncludeROI -ROI_Currency GBP -ROI_AverageCostPerHour 60

This command shows the ROI calculation using an hourly cost of 60 GBP. Pass the ROI_Quote* values in GBP too, as no currency conversion is done.

#>
[CmdletBinding()]
param (
    [string]$SavePath = "$env:TEMP\IntuneReports",
    [ValidateSet('csv', 'json')] 
    [string]$FormatChoice = 'csv',
    [ValidateSet('v1.0', 'beta')] 
    [string]$EndpointVersion = 'beta',
    [string]$GraphScopes = "DeviceManagementApps.Read.All, DeviceManagementManagedDevices.Read.All",
    [string]$TenantId = '',
    [string]$ClientId = '',
    [string]$CertThumbprint = '',
    [string]$ClientSecret = '',
    [ValidateSet('ApplicationCertificate', 'ApplicationClientSecret', 'Delegated')] 
    [string]$AuthFlow = 'Delegated',
    [ValidateSet('AppInvRawData', 'AppInvAggregate')]
    [string]$ReportingEndpointReportName = 'AppInvAggregate',
    [string]$AppInvRawData_Filter = '', # MS Document suggests filters are not supported for AppInvRawData but it works! For example "Platform eq 'Windows'"
    [string[]]$AppInvRawData_SelectedProperties = @(
        "ApplicationKey",
        "ApplicationName",
        "ApplicationVersion",
        "DeviceName",
        "OSVersion",
        "Platform",
        "EmailAddress"
    ),
    [string[]]$AppInvAggregate_SelectedProperties = @(
        "ApplicationKey",
        "ApplicationName",
        "ApplicationPublisher",
        "ApplicationVersion",
        "DeviceCount",
        "Platform"
    ),
    [string[]]$AppNameExclusions = @(
        "Microsoft.*", 
        "MicrosoftWindows.*", 
        "Clipchamp.*", 
        "Microsoft Intune Management Extension",
        "Patch My PC Publishing Service", 
        "Microsoft Configuration Manager Console"
    ),
    [ValidatePattern('^https://.*')]
    [string]$XmlUrl = "https://api.patchmypc.com/downloads/xml/supportedproducts.xml",
    [switch]$UseExistingAppReportData = $false,
    [switch]$IncludeROI = $false,
    [switch]$NoPrompt = $false,
    [ValidateRange(1, 1440)]
    [int]$ReportTimeoutMinutes = 60,
    [ValidateRange(1, 300)]
    [int]$ROI_AverageAppsPerYear = 8,
    [ValidateRange(1, 24)]
    [int]$ROI_AverageHoursPerApp = 4,
    [ValidateRange(1, 1000)]
    [int]$ROI_AverageCostPerHour = 100,
    [ValidateSet('USD', 'EUR', 'GBP')]
    [string]$ROI_Currency = "USD",
    [ValidateNotNullOrEmpty()]
    [string]$ROI_SKU1 = "Enterprise Premium",
    [ValidateNotNullOrEmpty()]
    [string]$ROI_SKU2 = "Enterprise Plus",
    [ValidateRange(0, 100000)]
    [int]$ROI_Quote1 = 5000,
    [ValidateRange(0.01, 100)]
    [double]$ROI_Quote1_Device = 5,
    [ValidateRange(0, 100000)]
    [int]$ROI_Quote2 = 3500,
    [ValidateRange(0.01, 100)]
    [double]$ROI_Quote2_Device = 3.5,
    [string[]]$IgnorePrefixes = @(),
    [switch]$DisplayNameHasNoSpaces = $false,
    [switch]$DetailedOutput = $false
)


$VerbosePreference = "SilentlyContinue"

# App-only sign-in is normally used for unattended runs, so never prompt in those flows
if ($AuthFlow -ne 'Delegated') {
    $NoPrompt = $true
}

# Warn if ROI values were passed without asking for the ROI calculation
$boundROIParams = @($PSBoundParameters.Keys | Where-Object { $_ -like 'ROI_*' })
if (-not $IncludeROI -and $boundROIParams.Count -gt 0) {
    Write-Warning ("The following parameters are ignored because -IncludeROI was not specified: {0}" -f ($boundROIParams -join ', '))
}

function Get-CleanAppName {
    param(
        [string]$AppName,
        [string[]]$Prefixes
    )
    
    if (-not $Prefixes) {
        return $AppName
    }

    foreach ($prefix in $Prefixes) {

        if ($AppName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
            $cleanName = $AppName.Substring($prefix.Length)
            break
        }
        else {
            $cleanName = $AppName
        }
    }

    return $cleanName
}

# Function to download and parse XML
Function Get-Xml {
    [CmdletBinding()]
    Param(
        [String]$Url
    )

    try {
        Write-Host ("Downloading Patch My PC SupportedProducts XML from '{0}'" -f $Url) -ForegroundColor Cyan
        $response = Invoke-WebRequest -Uri $Url -UseBasicParsing
        $xmlContent = [xml]$response.Content
        Write-Host "SupportedProducts XML downloaded and parsed successfully." -ForegroundColor Green
        return $xmlContent
    }
    catch {
        Write-Error ("Failed to download or parse the Patch My PC SupportedProducts XML. Error: {0}" -f $_)
        break
    }
}

# Function to request the report and handle progress display
Function Request-Report {
    param (
        [string]$reportEndpoint,
        [string]$reportName,
        [string]$formatChoice,
        [string]$filter,
        [string[]]$selectedProperties
    )

    $body = @{
        reportName       = $reportName
        localizationType = "ReplaceLocalizableValues"
        filter           = $filter
        format           = $formatChoice
        select           = $selectedProperties
    } | ConvertTo-Json -Depth 3

    try {
        Write-Host ("Requesting the report for {0}..." -f $reportName) -ForegroundColor Cyan
        $response = Invoke-MgGraphRequest -Uri $reportEndpoint -Method Post -Body $body -ContentType "application/json"
    }
    catch {
        Write-Error ("Failed to post the report {0}. Error: {1}" -f $reportName, $_)
        exit
    }

    $jobId = $response.id
    $pollingEndpoint = "https://graph.microsoft.com/$($EndpointVersion)/deviceManagement/reports/exportJobs('$($jobId)')"
    $reportStatus = $null
    $pollSeconds = 5
    $maxStatusErrors = 5
    $statusErrors = 0
    $timer = [System.Diagnostics.Stopwatch]::StartNew()

    # The export job status is one of: unknown, notStarted, inProgress, completed, failed
    while ($true) {
        try {
            $jobStatusResponse = Invoke-MgGraphRequest -Uri $pollingEndpoint -Method Get -ErrorAction Stop
            $reportStatus = $jobStatusResponse.status
            $statusErrors = 0
        }
        catch {

            # A single failed status check (for example throttling) is retried. Give up after several in a row
            $statusErrors++
            if ($statusErrors -ge $maxStatusErrors) {
                Write-Host ""
                Write-Error ("Failed to get the report status {0} times in a row. Error: {1}" -f $statusErrors, $_)
                exit
            }
        }

        if ($reportStatus -eq 'completed') {
            break
        }

        if ($reportStatus -eq 'failed') {
            Write-Host ""
            Write-Error ("Intune reported that the {0} export job '{1}' failed. Try again later. For large tenants, the AppInvAggregate report is much smaller." -f $reportName, $jobId)
            exit
        }

        if ($timer.Elapsed.TotalMinutes -ge $ReportTimeoutMinutes) {
            Write-Host ""
            Write-Error ("The {0} export job '{1}' did not complete within {2} minutes (last status: '{3}'). Increase -ReportTimeoutMinutes or try again later." -f $reportName, $jobId, $ReportTimeoutMinutes, $reportStatus)
            exit
        }

        # Display the status and elapsed time, overwriting the same line
        $timeTaken = $timer.Elapsed
        Write-Host -NoNewline ("`rWaiting for the report to complete (status: {0}): {1:D2}:{2:D2}:{3:D2}   " -f $reportStatus, [int][math]::Floor($timeTaken.TotalHours), $timeTaken.Minutes, $timeTaken.Seconds)

        Start-Sleep -Seconds $pollSeconds
    }

    # Clear the progress line after completion
    Write-Host ("`rReport generation completed in {0:N2} minutes." -f $timer.Elapsed.TotalMinutes)

    $timer.Stop()

    return $jobStatusResponse.url
}

function Get-IntuneDeviceCount {
    param (
        [ValidateSet('Windows', 'macOS')]
        [string]$OperatingSystem = 'Windows'
    )

    try {

        # Define the API endpoint for managed devices with a filter for the operating system
        $filter = "operatingSystem eq '$OperatingSystem'"
        $uri = "https://graph.microsoft.com/$($EndpointVersion)/deviceManagement/managedDevices?`$filter=$filter&`$count=true"

        # Make the request using Invoke-MgGraphRequest
        Write-Host ("Retrieving the number of {0} devices enrolled in Intune as this report does not contain device information..." -f $OperatingSystem) -ForegroundColor Cyan
        $response = Invoke-MgGraphRequest -Method Get -Uri $uri

        # Extract the count from the response
        $osDeviceCount = $response.'@odata.count'

        # Output the count
        Write-Host ("Number of Intune enrolled {0} devices: {1}" -f $OperatingSystem, $osDeviceCount) -ForegroundColor Green

        return $osDeviceCount

    }
    catch {
        return $null
    }
}

# Function to clean up files
Function Remove-ZipFile {
    param (
        [string]$ZipFilePath
    )

    # Clean up by deleting the zip file after extraction
    try {
        Remove-Item -Path $ZipFilePath -Force -ErrorAction Stop
        Write-Host ("Deleted zip file: {0}" -f $ZipFilePath) -ForegroundColor Green
    }
    catch {
        Write-Error ("Failed to delete the zip file. Error: {0}" -f $_.Exception.Message)
    }
}

# Function to turn a SQL LIKE pattern from the SupportedProducts XML into a PowerShell wildcard pattern
Function ConvertTo-LikePattern {
    param (
        [string]$SqlPattern
    )

    if ([string]::IsNullOrWhiteSpace($SqlPattern)) {
        return $null
    }

    return $SqlPattern.Trim().Replace('%', '*').Replace('_', '?')
}

# Function to get a product's name without its installer and architecture details,
# for example 'Google Chrome (MSI-x64)' becomes 'Google Chrome' and '7-Zip (x64) - EXE Install' becomes '7-Zip'
Function Get-ProductFamilyName {
    param (
        [string]$ProductName
    )

    $familyName = $ProductName -replace '\s*\([^)]*\)', ''
    $familyName = $familyName -replace '\s+-\s+(MSI|EXE|MSP|User|Machine)[^-]*$', ''

    return ($familyName -replace '\s+', ' ').Trim()
}

# Function to import the report data from a CSV or JSON file
Function Import-ReportData {
    param (
        [string]$Path,
        [string]$Format
    )

    switch ($Format) {
        'csv' {
            return @(Import-Csv -Path $Path)
        }
        'json' {
            $json = Get-Content -Path $Path -Raw | ConvertFrom-Json

            # The export can be a plain array of rows, or an object holding the rows in 'values'
            if ($null -ne $json -and $json.PSObject.Properties['values']) {
                $rows = @($json.values)

                # If the rows are arrays of values, use the schema to turn them into objects
                if ($rows.Count -gt 0 -and $rows[0] -is [array] -and $json.PSObject.Properties['schema']) {
                    $columns = @($json.schema | ForEach-Object { if ($_.PSObject.Properties['Column']) { $_.Column } else { [string]$_ } })
                    $rows = foreach ($row in $rows) {
                        $rowObject = [ordered]@{}
                        for ($i = 0; $i -lt $columns.Count; $i++) {
                            $rowObject[$columns[$i]] = $row[$i]
                        }
                        [pscustomobject]$rowObject
                    }
                }

                return @($rows)
            }

            return @($json)
        }
    }
}

# Function to save results to a CSV or JSON file
Function Save-Results {
    param (
        [array]$Data,
        [string]$Path,
        [string]$Format,
        [string]$Description
    )

    $rows = @($Data | Where-Object { $null -ne $_ })

    Write-Host ("Saving {0} to {1}: {2}" -f $Description, $Format.ToUpper(), $Path) -ForegroundColor Cyan

    switch ($Format) {
        'csv' {
            if ($rows.Count -gt 0) {
                $rows | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
            }
            else {
                Set-Content -Path $Path -Value '' -Encoding UTF8
            }
        }
        'json' {
            ConvertTo-Json -InputObject $rows -Depth 3 | Set-Content -Path $Path -Encoding UTF8
        }
    }
}

# Function to match applications with supported products
# Each inventory row is matched once. Several supported products can share the same name pattern (for example the EXE, MSI
# and per-user versions of an app) and inventory can't tell them apart, so the row is linked to all of them and counted once.
Function Find-Applications {
    param (
        [array]$ApplicationData,
        [array]$SupportedProducts
    )

    $matchedApplications = [System.Collections.Generic.List[object]]::new()
    $unmatchedApplications = [System.Collections.Generic.List[object]]::new()

    # Each distinct app name is tested against the catalog only once
    $nameCache = @{}

    $totalApps = $ApplicationData.Count
    $progressInterval = [math]::Max(1, [math]::Floor($totalApps / 100))
    $currentAppIndex = 0

    foreach ($app in $ApplicationData) {

        $currentAppIndex++

        $appName = [string]$app.ApplicationName
        $appVersion = [string]$app.ApplicationVersion
        $deviceName = if ($app.PSObject.Properties['DeviceName']) { $app.DeviceName } else { $null }

        # Platform of the app (Windows or MacOS). Reports without a Platform column are treated as Windows
        $platform = if ($app.PSObject.Properties['Platform'] -and -not [string]::IsNullOrWhiteSpace($app.Platform)) { [string]$app.Platform } else { 'Windows' }
        $isMacApp = $platform -like 'mac*'

        # AppInvAggregate has one row per app version with a DeviceCount column. AppInvRawData has one row per device
        $rowDeviceCount = 1
        if ($app.PSObject.Properties['DeviceCount']) {
            $parsedDeviceCount = 0
            if ([int]::TryParse([string]$app.DeviceCount, [ref]$parsedDeviceCount)) {
                $rowDeviceCount = $parsedDeviceCount
            }
        }

        # Remove any prefixes we were asked to ignore
        $cleanAppName = if ($IgnorePrefixes) { Get-CleanAppName -AppName $appName -Prefixes $IgnorePrefixes } else { $appName }

        # macOS apps are only tested against products Patch My PC also supports on macOS, so they are cached separately
        $cacheKey = "{0}|{1}" -f $isMacApp, $cleanAppName

        if (-not $nameCache.ContainsKey($cacheKey)) {

            $nameMatches = [System.Collections.Generic.List[object]]::new()

            foreach ($product in $SupportedProducts) {

                if ($isMacApp -and -not $product.SupportsMacOS) {
                    continue
                }

                $isIncluded = $false
                foreach ($includePattern in $product.IncludePatterns) {
                    if ($includePattern.IsMatch($cleanAppName)) {
                        $isIncluded = $true
                        break
                    }
                }

                if (-not $isIncluded) {
                    continue
                }

                $isExcluded = $false
                foreach ($excludePattern in $product.ExcludePatterns) {
                    if ($excludePattern.IsMatch($cleanAppName)) {
                        $isExcluded = $true
                        break
                    }
                }

                if (-not $isExcluded) {
                    $nameMatches.Add($product)
                }
            }

            $nameCache[$cacheKey] = $nameMatches.ToArray()
        }

        # Keep only the products whose version pattern (if they have one) fits this version
        # The version patterns are for the Windows products, so they are not applied to macOS apps
        $matchedProducts = @(foreach ($product in $nameCache[$cacheKey]) {
                if ($isMacApp -or -not $product.VersionPattern -or $product.VersionPattern.IsMatch($appVersion)) {
                    $product
                }
            })

        if ($matchedProducts.Count -gt 0) {

            if ($isMacApp) {

                # The catalog's products are the Windows installers, so for macOS show the product name without installer details
                $matchedProductName = (@($matchedProducts.FamilyName) | Select-Object -Unique) -join ' | '
                $matchedProductId = $null
            }
            else {
                $matchedProductName = @($matchedProducts.Name) -join ' | '
                $matchedProductId = @($matchedProducts.Id) -join ' | '
            }

            $matchedApplications.Add([pscustomobject]@{
                    Platform             = $platform
                    DeviceName           = $deviceName
                    DeviceCount          = $rowDeviceCount
                    MatchedAppInvName    = $appName
                    MatchedAppInvVersion = $appVersion
                    MatchedPMPCProduct   = $matchedProductName
                    MatchedPMPCProductId = $matchedProductId
                    MatchedOnName        = (@($matchedProducts.IncludeText) | Sort-Object -Unique) -join ', '
                    MatchedOnVersion     = if ($isMacApp) { $null } else { (@($matchedProducts.VersionText | Where-Object { $_ }) | Sort-Object -Unique) -join ', ' }
                })
        }
        else {
            $unmatchedApplications.Add([pscustomobject]@{
                    Platform               = $platform
                    DeviceName             = $deviceName
                    DeviceCount            = $rowDeviceCount
                    UnmatchedAppInvName    = $appName
                    UnmatchedAppInvVersion = $appVersion
                })
        }

        # Show progress every 1% rather than for every row, as writing to the console is slow
        if (($currentAppIndex % $progressInterval -eq 0) -or ($currentAppIndex -eq $totalApps)) {
            $progressPercent = [math]::Round(($currentAppIndex / $totalApps) * 100)
            Write-Host -NoNewline ("`rProgress: {0}% (Processing app {1} of {2})" -f $progressPercent, $currentAppIndex, $totalApps) -ForegroundColor Yellow
        }
    }

    Write-Host ("`r`nProcessing complete. Found {0} matched applications in {1}." -f $matchedApplications.Count, $ReportingEndpointReportName) -ForegroundColor Green

    return $matchedApplications.ToArray(), $unmatchedApplications.ToArray()
}

# Function to calculate ROI based on matched applications
Function Measure-ROI {
    param (
        [int]$TotalMatchedApps,
        [int]$ROI_AverageAppsPerYear,
        [int]$ROI_AverageHoursPerApp,
        [int]$ROI_AverageCostPerHour,
        [string]$ROI_Currency,
        [string]$ROI_SKU1,
        [string]$ROI_SKU2,
        [int]$ROI_Quote1,
        [double]$ROI_Quote1_Device,
        [int]$ROI_Quote2,
        [double]$ROI_Quote2_Device,
        [int]$DeviceCount
    )

    # Initialize values
    $AnnualHoursSaving = $TotalMatchedApps * $ROI_AverageAppsPerYear * $ROI_AverageHoursPerApp
    $AnnualCostSaving = $AnnualHoursSaving * $ROI_AverageCostPerHour

    # Create an array to hold results
    $result = @()

    # Calculate the device quote based on the number of devices
    if ($DeviceCount -ne 0) {
        $deviceQuote1 = $DeviceCount * $ROI_Quote1_Device
        $deviceQuote2 = $DeviceCount * $ROI_Quote2_Device
   
        # Does the device quote exceed the current ROI_Quotes?
        if ($deviceQuote1 -gt $ROI_Quote1) {
            $ROI_FinalQuote1 = $deviceQuote1
        }
        else {
            $ROI_FinalQuote1 = $ROI_Quote1
        }

        if ($deviceQuote2 -gt $ROI_Quote2) {
            $ROI_FinalQuote2 = $deviceQuote2
        }
        else {
            $ROI_FinalQuote2 = $ROI_Quote2
        }

    }
    else {
        $ROI_FinalQuote1 = $ROI_Quote1
        $ROI_FinalQuote2 = $ROI_Quote2
    }

    # Calculate the cost saving if the quote is based on the number of devices
    $AnnualCostSaving1 = $AnnualCostSaving - $ROI_FinalQuote1
    $AnnualCostSaving2 = $AnnualCostSaving - $ROI_FinalQuote2

    # Create first row for ROI Quote 1
    $row1 = [PSCustomObject]@{
        Annual_Cost_Saving = "{0:N0} {1}" -f $AnnualCostSaving1, $ROI_Currency
        Annual_Time_Saving = "{0:N0} Hours" -f $AnnualHoursSaving
        Pricing_SKU        = $ROI_SKU1
        Price_per_Device   = "{0:N2} {1}" -f $ROI_Quote1_Device, $ROI_Currency
        Est_Quote          = if ($DeviceCount -eq 0) { 'N/A' } 
        else { "{0:N0} {1}" -f $ROI_FinalQuote1, $ROI_Currency }
    }

    # Add the first row to the result
    $result += $row1

    # Create second row for ROI Quote 2
    $row2 = [PSCustomObject]@{
        Annual_Cost_Saving = "{0:N0} {1}" -f $AnnualCostSaving2, $ROI_Currency
        Annual_Time_Saving = "{0:N0} Hours" -f $AnnualHoursSaving
        Pricing_SKU        = $ROI_SKU2
        Price_per_Device   = "{0:N2} {1}" -f $ROI_Quote2_Device, $ROI_Currency
        Est_Quote          = if ($DeviceCount -eq 0) { 'N/A' } 
        else { "{0:N0} {1}" -f $ROI_FinalQuote2, $ROI_Currency }
    }

    # Add the second row to the result
    $result += $row2

    return $result
}

# Initialize the filter variable based on the ReportingEndpointReportName
switch ($ReportingEndpointReportName) {
    'AppInvRawData' {
        $filter = $AppInvRawData_Filter
        $selectedProperties = $AppInvRawData_SelectedProperties
    }
    'AppInvAggregate' {
        $filter = $null
        $selectedProperties = $AppInvAggregate_SelectedProperties
    }
}

# Test if the SavePath exists and create it if it doesn't
if (-not (Test-Path -Path $SavePath)) {
    try {
        # Attempt to create the directory
        New-Item -ItemType Directory -Path $SavePath -ErrorAction Stop
        Write-Host ("Reports directory '{0}' created successfully." -f $SavePath) -ForegroundColor Green
    }
    catch {
        Write-Error ("Failed to create directory '{0}'. Error: {1}" -f $SavePath, $_)
        break
    }
}
else {
    Write-Host ("Directory '{0}' already exists." -f $SavePath) -ForegroundColor Yellow
}

# Step 1: Get the application inventory data, reusing an existing report if asked to
Write-Host "Checking for an existing inventory data file..." -ForegroundColor Cyan

# The report file extracted from Intune is named after the report, for example AppInvAggregate_<guid>.csv
$searchPattern = "${ReportingEndpointReportName}_*.$FormatChoice"
$existingDataFile = Get-ChildItem -Path $SavePath -Filter $searchPattern -File | Sort-Object LastWriteTime -Descending | Select-Object -First 1

$reuseExistingData = $false

if ($existingDataFile) {
    if ($UseExistingAppReportData) {
        $reuseExistingData = $true
    }
    elseif (-not $NoPrompt) {
        $reuseChoice = Read-Host (
            "The {0} inventory data file '{1}' was created on {2}. Reuse it? (y/n)" -f `
                $ReportingEndpointReportName, `
                $existingDataFile.Name, `
                $existingDataFile.LastWriteTime.ToString("yyyy-MM-dd HH:mm")
        )
        $reuseExistingData = ($reuseChoice -eq 'y')
    }
}
elseif ($UseExistingAppReportData) {
    Write-Host ("No existing {0} inventory data file found in '{1}'. A new report will be requested." -f $ReportingEndpointReportName, $SavePath) -ForegroundColor Yellow
}

if ($reuseExistingData) {
    Write-Host ("Reusing existing inventory data from '{0}'." -f $existingDataFile.FullName) -ForegroundColor Green
    $dataFilePath = $existingDataFile.FullName
}
else {

    # Prepare the report request and endpoint and connect to Graph
    Write-Host "Connecting to Graph..." -ForegroundColor Cyan
    
    $moduleName = 'Microsoft.Graph.Authentication'
    $module = Get-Module -ListAvailable -Name $moduleName

    if (-not $module) {
        # Install the module if it is not installed
        Install-Module -Name $moduleName -Scope CurrentUser -AllowClobber -Force -ErrorAction SilentlyContinue
        Write-Host "Module '$moduleName' installed."
    }
    else {
        Write-Host "Module '$moduleName' is already installed. Skipping installation."
    }

    Write-Host 'Connecting to Microsoft Graph...'
    
    switch ($authFlow) {
    
        # Connect using the application authentication flow and certificate thumbprint
        'ApplicationCertificate' {
            Write-Host 'Using application authentication flow with certificate.'

            if ([string]::IsNullOrWhiteSpace($certThumbprint) -or [string]::IsNullOrWhiteSpace($tenantId) -or [string]::IsNullOrWhiteSpace($clientId)) { 
                Write-Error ("Some authentication information is missing. Please specify the certThumbprint, clientId and tenantId variables at the top of this script.") 
                exit
            }

            $stores = @("CurrentUser", "LocalMachine")

            foreach ($store in $stores) {
                $certThumbprintFound = Get-ChildItem -Path "Cert:\$store\My" | Where-Object { $_.Thumbprint -eq $certThumbprint } | Select-Object -ExpandProperty Thumbprint
                
                if ($certThumbprintFound) {
                    Write-Host ("Certificate with thumbprint '{0}' found in the '{1}' store." -f $certThumbprint, $store)
                    break
                }
            }

            if (-not $certThumbprintFound) {
                Write-Error ("No certificate found. Please ensure you have a certificate with the thumbprint '{0}' in either the Computer or User personal certificate store." -f $certThumbprint)
                exit
            }

            try {
                Connect-MgGraph -ClientId $clientId -TenantId $tenantId -CertificateThumbprint $certThumbprint -ErrorAction Stop
            }
            catch {
                Write-Error ("Failed to connect to Microsoft Graph. Error: {0}" -f $_)
                exit
            }
        }

        # Connect using the application authentication flow and client secret
        'ApplicationClientSecret' {
            Write-Host 'Using application authentication flow with client secret.'

            if ([string]::IsNullOrWhiteSpace($clientSecret) -or [string]::IsNullOrWhiteSpace($tenantId) -or [string]::IsNullOrWhiteSpace($clientId)) { 
                Write-Error ("Some authentication information is missing. Please specify the clientSecret, clientId and tenantId variables at the top of this script.") 
                exit
            }

            try {
                $clientSecretSecure = ConvertTo-SecureString -String $clientSecret -AsPlainText -Force
                $clientCredential = New-Object -TypeName System.Management.Automation.PSCredential -ArgumentList $clientId, $clientSecretSecure
                Connect-MgGraph -ClientSecretCredential $clientCredential -TenantId $tenantId
            }
            catch {
                Write-Error ("Failed to connect to Microsoft Graph. Error: {0}" -f $_)
                exit
            }
        }

        # Connect using the delegated authentication flow
        'Delegated' {
            Write-Host 'Using delegated authentication flow...'
            try {
                Connect-MgGraph -Scopes $GraphScopes -ErrorAction Stop
            }
            catch {
                Write-Error ("Failed to connect to Microsoft Graph. Error: {0}" -f $_)
                exit
            }
        }

        # Invalid authentication flow
        default {
            Write-Error "Invalid authentication flow. Please specify a valid authentication flow."
            exit
        }
    }

    $reportEndpoint = "https://graph.microsoft.com/$($EndpointVersion)/deviceManagement/reports/exportJobs"
    $downloadUri = Request-Report -reportEndpoint $reportEndpoint -reportName $ReportingEndpointReportName -formatChoice $FormatChoice -filter $filter -selectedProperties $selectedProperties

    # Define the path for the zip file to be saved
    Write-Host "Downloading the report zip file..." -ForegroundColor Cyan
    $tempPath = [System.IO.Path]::Combine($SavePath, "$([guid]::NewGuid()).zip")

    try {
        Invoke-WebRequest -Uri $downloadUri -OutFile $tempPath -UseBasicParsing -ErrorAction Stop
    }
    catch {
        Write-Error ("Failed to download the report {0}. Error: {1}" -f $ReportingEndpointReportName, $_)
        exit
    }

    # Extract into an empty folder so we pick up exactly the file from this report
    Write-Host "Extracting the zip file..." -ForegroundColor Cyan
    $extractPath = Join-Path -Path $SavePath -ChildPath ([guid]::NewGuid().ToString())

    try {
        Expand-Archive -Path $tempPath -DestinationPath $extractPath -Force -ErrorAction Stop
    }
    catch {
        Write-Error ("Failed to extract the zip file {0}. Error: {1}" -f $tempPath, $_)
        exit
    }

    $extractedFile = Get-ChildItem -Path $extractPath -Filter "*.$FormatChoice" -File -Recurse | Select-Object -First 1

    if ($null -eq $extractedFile) {
        Write-Error ("No {0} file found in the extracted files." -f $FormatChoice)
        exit
    }

    # Move the report into the save path and stamp it with the current time, so the newest report is offered for reuse next time
    $dataFilePath = Join-Path -Path $SavePath -ChildPath $extractedFile.Name
    Move-Item -Path $extractedFile.FullName -Destination $dataFilePath -Force
    (Get-Item -Path $dataFilePath).LastWriteTime = Get-Date
    Remove-Item -Path $extractPath -Recurse -Force -ErrorAction SilentlyContinue

    # Call the Remove-ZipFile function to handle deletion of the zip file
    Remove-ZipFile -ZipFilePath $tempPath
}

# Import the report data (CSV or JSON) based on the $FormatChoice
Write-Host ("Importing {0} data from: {1}" -f $FormatChoice, $dataFilePath) -ForegroundColor Cyan

try {
    $appReportData = @(Import-ReportData -Path $dataFilePath -Format $FormatChoice)
    Write-Host ("Imported {0} applications from {1}" -f $appReportData.Count, $FormatChoice.ToUpper()) -ForegroundColor Yellow
}
catch {
    Write-Error ("Failed to import the {0} file. Error: {1}" -f $FormatChoice, $_)
    exit
}

# Get the Intune device count if the report is AppInvAggregate (only needed for the ROI calculation)
if ($IncludeROI -and $ReportingEndpointReportName -eq 'AppInvAggregate') {

    # Call the function to get the Intune Windows and macOS device counts
    $deviceCount = [int](Get-IntuneDeviceCount -OperatingSystem 'Windows') + [int](Get-IntuneDeviceCount -OperatingSystem 'macOS')
}

# Step 2: Get XML content (download)
Write-Host "Getting Patch My PC SupportedProducts XML..." -ForegroundColor Cyan
$xmlContent = Get-Xml -Url $XmlUrl

if (-not $xmlContent) {
    Write-Error "Failed to get XML content."
    exit
}

# Step 3: Preprocess supported products, building the wildcard patterns once rather than for every app
Write-Host "Preprocessing supported products from XML..." -ForegroundColor Cyan
$wildcardOptions = [System.Management.Automation.WildcardOptions]::IgnoreCase
$supportedProducts = [System.Collections.Generic.List[object]]::new()

foreach ($vendor in $xmlContent.SupportedProducts.Vendor) {
    foreach ($product in $vendor.Product) {

        # Skip products that are split into other products
        if ($product.ProductSplit) {
            continue
        }

        $includeText = ConvertTo-LikePattern -SqlPattern $product.SQLSearchInclude

        # Products without an include pattern can't be matched against inventory
        if (-not $includeText) {
            continue
        }

        $includeTexts = @($includeText)
        $excludeTexts = @(
            @(
                (ConvertTo-LikePattern -SqlPattern $product.SQLSearchExclude),
                (ConvertTo-LikePattern -SqlPattern $product.Exclude)
            ) | Where-Object { $_ }
        )

        # If display names in inventory have no spaces, also test the patterns with the spaces removed
        if ($DisplayNameHasNoSpaces) {
            $includeTexts = @(@($includeTexts) + @($includeTexts | ForEach-Object { $_.Replace(' ', '') }) | Select-Object -Unique)
            $excludeTexts = @(@($excludeTexts) + @($excludeTexts | ForEach-Object { $_.Replace(' ', '') }) | Select-Object -Unique)
        }

        $versionText = ConvertTo-LikePattern -SqlPattern $product.SQLSearchVersionInclude

        $supportedProducts.Add([pscustomobject]@{
                Name            = $product.Name
                Id              = $product.Id
                SupportsMacOS   = ($null -ne $product.SelectSingleNode('MacOSApp'))
                FamilyName      = Get-ProductFamilyName -ProductName $product.Name
                IncludeText     = $includeText
                IncludePatterns = @($includeTexts | ForEach-Object { [System.Management.Automation.WildcardPattern]::new($_, $wildcardOptions) })
                ExcludePatterns = @($excludeTexts | ForEach-Object { [System.Management.Automation.WildcardPattern]::new($_, $wildcardOptions) })
                VersionText     = $versionText
                VersionPattern  = if ($versionText) { [System.Management.Automation.WildcardPattern]::new($versionText, $wildcardOptions) } else { $null }
            })
    }
}

# Output the number of supported products
Write-Host ("Extracted {0} supported products from XML" -f $supportedProducts.Count) -ForegroundColor Cyan

# Step 4: Match the applications against the supported products
$totalApps = $appReportData.Count
Write-Host ("Checking {0} applications against supported products..." -f $totalApps)

# Check if DeviceName exists in the report data (AppInvRawData)
$hasDeviceName = ($totalApps -gt 0) -and ($null -ne $appReportData[0].PSObject.Properties['DeviceName'])

# Count the unique devices in the whole report before filtering, for the ROI calculation
$reportDeviceCount = 0
if ($IncludeROI -and $hasDeviceName) {
    $reportDevices = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($row in $appReportData) {
        if (-not [string]::IsNullOrWhiteSpace($row.DeviceName)) {
            [void]$reportDevices.Add($row.DeviceName)
        }
    }
    $reportDeviceCount = $reportDevices.Count
}

# Sanitise the raw data and remove apps to ignore
Write-Host "Filtering apps and excluding the following patterns from the collected results:" -ForegroundColor Cyan
$AppNameExclusions | ForEach-Object { Write-Host " - $_" -ForegroundColor Cyan }

# Apply the filter to exclude matching app names
$appReportData = @($appReportData | Where-Object {

        # Check if the ApplicationName matches any of the exclusion patterns
        $excludeMatch = $false
        foreach ($pattern in $AppNameExclusions) {
            if ($_.ApplicationName -like $pattern) {
                $excludeMatch = $true
                break  # Exit the loop if a match is found
            }
        }
        -not $excludeMatch  # Only include apps that do not match any exclusion patterns
    })

# Get the total number of apps after filtering
$totalAppsToMatch = $appReportData.Count
Write-Host "Total applications to test after filtering: $totalAppsToMatch" -ForegroundColor Green

# Call the Find-Applications function and capture the results for all apps in one go
$matchedApps, $unmatchedApps = Find-Applications -ApplicationData $appReportData -SupportedProducts $supportedProducts.ToArray()
$matchedApps = @($matchedApps)
$unmatchedApps = @($unmatchedApps)

# Display the totals
$totalSkippedApps = $totalApps - $totalAppsToMatch
Write-Host ("Total skipped applications (matched the exclusion patterns above): {0}" -f $totalSkippedApps) -ForegroundColor Yellow

# Function to count the devices in a group of report rows
# AppInvRawData has a row per device, so count the unique device names. AppInvAggregate has a DeviceCount per app version, so add them up
Function Get-GroupDeviceCount {
    param (
        [array]$Rows
    )

    if ($hasDeviceName) {
        return @($Rows | ForEach-Object { $_.DeviceName } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique).Count
    }

    return [int](($Rows | Measure-Object -Property DeviceCount -Sum).Sum)
}

# Group matched applications by platform and product to calculate the totals
# Wrapped in @() so .Count is correct in Windows PowerShell 5.1 when only one product matches
$instanceCount = @($matchedApps | Group-Object -Property Platform, MatchedPMPCProduct | ForEach-Object {
        [pscustomobject]@{
            Platform              = $_.Group[0].Platform
            MatchedPMPCProduct    = $_.Group[0].MatchedPMPCProduct
            TotalDevices          = Get-GroupDeviceCount -Rows $_.Group
            TotalInstances        = $_.Count
            MatchedPMPCProductId  = $_.Group[0].MatchedPMPCProductId
            MatchedAppInvNames    = ($_.Group | Select-Object -ExpandProperty MatchedAppInvName | Sort-Object -Unique) -join ", "
            MatchedAppInvVersions = ($_.Group | Select-Object -ExpandProperty MatchedAppInvVersion | Sort-Object -Unique) -join ", "
            MatchedOnName         = ($_.Group | Select-Object -ExpandProperty MatchedOnName | Sort-Object -Unique) -join ", "
            TotalVersionCount     = @($_.Group | Select-Object -ExpandProperty MatchedAppInvVersion | Sort-Object -Unique).Count
            MatchedOnVersion      = ($_.Group | Select-Object -ExpandProperty MatchedOnVersion | Where-Object { $_ } | Sort-Object -Unique) -join ", "
        }
    })

# Display the table with the required columns in the desired order
if ($instanceCount.Count -gt 0) {
    Write-Host ("Found {0} apps in {1} that matched PMPC products" -f $instanceCount.Count, $ReportingEndpointReportName) -ForegroundColor Green

    if ($DetailedOutput) {

        # Detailed output with all matching columns
        $instanceCount | Format-Table -AutoSize -Property `
            Platform,
        MatchedPMPCProduct,
        @{Name = 'TotalDevices'; Expression = { [string]$_.TotalDevices } },
        @{Name = 'MatchedOnName'; Expression = { $_.MatchedOnName } },
        @{Name = 'MatchedOnVersion'; Expression = { $_.MatchedOnVersion } },
        @{Name = 'MatchedAppInvNames'; Expression = { $_.MatchedAppInvNames } },
        @{Name = 'TotalVersions'; Expression = { [string]$_.TotalVersionCount } },
        @{Name = 'MatchedAppInvVersions'; Expression = { $_.MatchedAppInvVersions } }
    }
    else {
        # Default summary output
        $instanceCount | Format-Table -AutoSize -Property `
            Platform,
        MatchedPMPCProduct,
        @{Name = 'TotalDevices'; Expression = { [string]$_.TotalDevices } },
        @{Name = 'TotalVersions'; Expression = { [string]$_.TotalVersionCount } }
    }
}

# Step 5: Calculate ROI (only when -IncludeROI is specified)
if ($instanceCount.Count -eq 0) {
    Write-Host "No PMPC matched applications found in the report - this very rarely happens!" -ForegroundColor Yellow
}
elseif (-not $IncludeROI) {
    Write-Host "Run the script with -IncludeROI to see the estimated time and cost saving." -ForegroundColor Cyan
}
else {

    # Use the unique devices in the whole report if it has device names (AppInvRawData)
    if ($reportDeviceCount -gt 0) {
        $deviceCount = $reportDeviceCount
    }
    else {

        # Check if the device count is available, typically this should be available for AppInvAggregate when we called Get-InTuneDeviceCount
        if (-not $deviceCount) { $deviceCount = 0 }
    }

    # Display the ROI calculation
    $roiResults = Measure-ROI -TotalMatchedApps $instanceCount.Count `
        -ROI_AverageAppsPerYear $ROI_AverageAppsPerYear `
        -ROI_AverageHoursPerApp $ROI_AverageHoursPerApp `
        -ROI_AverageCostPerHour $ROI_AverageCostPerHour `
        -ROI_Currency $ROI_Currency `
        -ROI_SKU1 $ROI_SKU1 `
        -ROI_SKU2 $ROI_SKU2 `
        -ROI_Quote1 $ROI_Quote1 `
        -ROI_Quote1_Device $ROI_Quote1_Device `
        -ROI_Quote2 $ROI_Quote2 `
        -ROI_Quote2_Device $ROI_Quote2_Device `
        -DeviceCount $deviceCount

    Write-Host "ROI Calculation:" -ForegroundColor Green
    Write-Host ("We found {0} apps in the {1} report that PMPC can patch!" -f $instanceCount.Count, $ReportingEndpointReportName) -ForegroundColor Green

    Write-Host "Calculation is based on the following assumptions:" -ForegroundColor Yellow
    Write-Host ("  - Average number of updates per application per year: {0}" -f $ROI_AverageAppsPerYear) -ForegroundColor Yellow
    Write-Host ("  - Average number of hours to research, package and test each application: {0}" -f $ROI_AverageHoursPerApp) -ForegroundColor Yellow
    Write-Host ("  - Average human cost per hour to package a single application: {0} {1}" -f $ROI_AverageCostPerHour, $ROI_Currency) -ForegroundColor Yellow
    Write-Host ("  - Number of devices in your environment: {0}" -f $deviceCount) -ForegroundColor Yellow

    if ($deviceCount -eq 0) {
        Write-Host "    * No device data was found in the report to calculate cost based on your device count." -ForegroundColor Yellow
    }

    # Output the results as a table
    $roiResults | Format-Table -AutoSize
    if ($deviceCount -ne 0) {
        Write-Host 'Please note: Estimated quotes do not reflect the multiple discounts we offer for partners, non-profits and multi-year purchases.' -ForegroundColor Yellow
    }
    Write-Host "You can request an accurate quote from our team at https://patchmypc.com/request-quote" -ForegroundColor Green
    Write-Host "Feature comparisons for our different SKUs can be found at https://patchmypc.com/request-quote#feature-comparison" -ForegroundColor Green
}

# Step 6: Save the matched and unmatched applications
Write-Host ""
$matchedOutputFile = Join-Path -Path $SavePath -ChildPath ("MatchedApps.$FormatChoice")
$unmatchedOutputRawFile = Join-Path -Path $SavePath -ChildPath ("UnmatchedApps.$FormatChoice")
$unmatchedOutputFile = Join-Path -Path $SavePath -ChildPath ("UnSupportedApps.$FormatChoice")
$supportedAppsOutputFile = Join-Path -Path $SavePath -ChildPath ("SupportedApps.$FormatChoice")

# Include DeviceName if the report has device names (AppInvRawData), otherwise the DeviceCount for each app version (AppInvAggregate)
$deviceColumn = if ($hasDeviceName) { 'DeviceName' } else { 'DeviceCount' }
$matchedColumns = @('Platform', $deviceColumn, 'MatchedAppInvName', 'MatchedAppInvVersion', 'MatchedPMPCProduct', 'MatchedPMPCProductId')
$unmatchedColumns = @('Platform', $deviceColumn, 'UnmatchedAppInvName', 'UnmatchedAppInvVersion')

# Group unmatched apps by platform and name, and count the devices
$unsupportedAppsData = @($unmatchedApps | Group-Object -Property Platform, UnmatchedAppInvName | ForEach-Object {
        [PSCustomObject]@{
            Platform               = $_.Group[0].Platform
            UnmatchedAppInvName    = $_.Group[0].UnmatchedAppInvName
            UnmatchedAppInvVersion = ($_.Group | Select-Object -ExpandProperty UnmatchedAppInvVersion | Sort-Object -Unique) -join ", "
            TotalDevices           = Get-GroupDeviceCount -Rows $_.Group
            TotalInstances         = $_.Count
        }
    })

# One row per matched product and platform
$supportedAppsData = @($instanceCount | ForEach-Object {
        [PSCustomObject]@{
            Platform              = $_.Platform
            MatchedAppInvName     = $_.MatchedAppInvNames
            MatchedAppInvVersions = $_.MatchedAppInvVersions
            TotalDevices          = $_.TotalDevices
            TotalInstances        = $_.TotalInstances
            MatchedPMPCProduct    = $_.MatchedPMPCProduct
            MatchedPMPCProductId  = $_.MatchedPMPCProductId
        }
    })

Save-Results -Data @($matchedApps | Select-Object -Property $matchedColumns) -Path $matchedOutputFile -Format $FormatChoice -Description 'matched results'
Save-Results -Data @($unmatchedApps | Select-Object -Property $unmatchedColumns) -Path $unmatchedOutputRawFile -Format $FormatChoice -Description 'unmatched results'
Save-Results -Data $unsupportedAppsData -Path $unmatchedOutputFile -Format $FormatChoice -Description 'unsupported app results'
Save-Results -Data $supportedAppsData -Path $supportedAppsOutputFile -Format $FormatChoice -Description 'supported apps results'

# Disconnect from Graph
if ((Get-Command -Name Get-MgContext -ErrorAction SilentlyContinue) -and (Get-MgContext)) {

    if ($NoPrompt) {
        Disconnect-MgGraph | Out-Null
        Write-Host "Disconnected from Microsoft Graph." -ForegroundColor Green
    }
    else {
        $disconnectChoice = Read-Host "Do you want to disconnect from Microsoft Graph? (y/n)"

        if ($disconnectChoice -eq 'y') {
            Disconnect-MgGraph | Out-Null
        }
        else {
            Write-Host "You chose not to disconnect from Microsoft Graph. You can use the Disconnect-MgGraph cmdlet to delete your session manually." -ForegroundColor Yellow
        }
    }
}
