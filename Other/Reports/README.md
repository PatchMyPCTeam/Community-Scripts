# Reports

PowerShell scripts that report on Microsoft Intune apps and app rollouts. They only read data: none of them change anything in Intune.

## Scripts in this folder

| Script | What it does | Output |
| --- | --- | --- |
| [Get-PMPCFoundApps.ps1](Get-PMPCFoundApps.ps1) | Finds the apps Intune has discovered on your Windows and macOS devices that Patch My PC can patch, and on how many devices. Can estimate the time and cost saved. | CSV or JSON files in `%TEMP%\IntuneReports` |
| [Get-IntuneReport.ps1](Get-IntuneReport.ps1) | Downloads common Intune reports through Graph: all apps, app install status, discovered apps, and detected apps with the devices they were found on. | CSV or JSON files in `%TEMP%\IntuneReports` |
| [Get-Win32AppRelationships.ps1](Get-Win32AppRelationships.ps1) | Maps Win32 app dependencies and supersedence in Intune, for one app, a name pattern or all apps. | Interactive HTML report, `%TEMP%\Win32AppRelationships.html` |
| [Get-UpdateRingForecast.ps1](Get-UpdateRingForecast.ps1) | Forecasts which app version each update ring will be on, day by day, and how many versions you'll support at once. Needs no Intune connection. | Interactive HTML report, `%TEMP%\UpdateRingForecast.html` |

## Requirements

- **PowerShell 7** is recommended.
- **Module:** `Microsoft.Graph.Authentication`, for every script except Get-UpdateRingForecast.ps1. Get-PMPCFoundApps.ps1 and Get-IntuneReport.ps1 install it for your user account if it's missing. For Get-Win32AppRelationships.ps1, install it first:

  ```powershell
  Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
  ```

- **Graph permissions:**

  | Script | Permissions | Sign-in options |
  | --- | --- | --- |
  | Get-PMPCFoundApps.ps1 | `DeviceManagementApps.Read.All`, `DeviceManagementManagedDevices.Read.All` | Delegated, app with certificate, app with client secret |
  | Get-IntuneReport.ps1 | `DeviceManagementApps.Read.All`, `DeviceManagementManagedDevices.Read.All` | Delegated, app with certificate, app with client secret |
  | Get-Win32AppRelationships.ps1 | `DeviceManagementApps.Read.All` | Delegated only |
  | Get-UpdateRingForecast.ps1 | None | None |

- **Downloaded file blocked?** If Windows won't run a script after you download it, unblock it first, for example `Unblock-File .\Get-PMPCFoundApps.ps1`.

---

## Get-PMPCFoundApps.ps1

Shows which apps Intune has discovered on your Windows and macOS devices that Patch My PC can patch, and on how many devices.

1. It requests the Discovered apps report from Intune through Microsoft Graph (the `AppInvAggregate` report by default).
2. It downloads the Patch My PC supported products catalog (the SupportedProducts XML).
3. It skips built-in Microsoft apps (`Microsoft.*`, `MicrosoftWindows.*`, `Clipchamp.*` and a few named tools), then matches each remaining app against the catalog's name patterns.
4. It shows a summary table and saves the results as CSV files (or JSON).
5. With `-IncludeROI`, it also estimates the time and cost saved, and a subscription quote.

### Run it

For most people, running it with no options is all you need:

```powershell
.\Get-PMPCFoundApps.ps1
```

What happens next:

1. If a report from an earlier run is in the save folder, it asks whether to reuse it. Answer `y` to skip the wait.
2. You sign in to Microsoft Graph.
3. Intune builds the report. A status line shows progress. The script gives up if Intune reports a failure, or after 60 minutes.
4. The summary table appears and the files are saved.
5. It asks whether to disconnect from Graph.

Unattended, with a certificate:

```powershell
.\Get-PMPCFoundApps.ps1 -AuthFlow ApplicationCertificate -TenantId <tenant-id> -ClientId <app-id> -CertThumbprint <thumbprint>
```

For a client secret, use `-AuthFlow ApplicationClientSecret` with `-ClientSecret` instead of `-CertThumbprint`. The certificate must be in your user or computer Personal store. The application sign-in options never stop to ask questions, so they suit scheduled runs.

| Option | What it does |
| --- | --- |
| `-IncludeROI` | Adds the estimated time and cost saving, and a subscription quote. Off by default. |
| `-DetailedOutput` | Shows the matched name and version patterns and every app name and version in the console. |
| `-ReportingEndpointReportName AppInvRawData` | Uses the per-device report, which adds device names. See [Seeing device names](#seeing-device-names). |
| `-SavePath <folder>` | Saves the files somewhere other than `%TEMP%\IntuneReports`. |
| `-FormatChoice json` | Saves JSON instead of CSV. |
| `-UseExistingAppReportData` | Reuses the newest saved report without asking. |
| `-NoPrompt` | Never asks questions. Already on for the application sign-in options. |
| `-ReportTimeoutMinutes <n>` | Waits up to *n* minutes for Intune to build the report. Default 60. |

Run `Get-Help .\Get-PMPCFoundApps.ps1 -Full` for every parameter, including the ROI assumptions.

### What you get

The console shows one line per Patch My PC product found, with `Platform`, `MatchedPMPCProduct`, `TotalDevices` and `TotalVersions`. The same results, with more detail, are saved to `%TEMP%\IntuneReports`:

| File | What it contains |
| --- | --- |
| `SupportedApps.csv` | The summary. One row per Patch My PC product and platform, with the app names and versions that matched, and `TotalDevices`. Start here. |
| `MatchedApps.csv` | Every discovered app that matched, with the product it matched and its device count. |
| `UnSupportedApps.csv` | One row per unmatched app name and platform, with its versions and `TotalDevices`. Useful for spotting gaps or catalog requests. |
| `UnmatchedApps.csv` | Every discovered app that didn't match. |
| `AppInvAggregate_<id>.csv` | The raw report from Intune. It's kept so the next run can reuse it. |

Every file has a `Platform` column (Windows or MacOS) you can filter on.

### Reading the results

Each discovered app is counted once, against one Patch My PC product or a group of its variants.

- **`TotalDevices`:** the default report gives a device count for each app version, and the script adds them up. A device with two versions of the same app is counted twice. Apps that update often or install per user, like OneDrive, can come out a little high.
- **`TotalVersions`:** how many different versions of the app were found.
- **`TotalInstances`** (files only): the number of report rows. In the default report that's the number of versions, not devices.
- **Products joined with `|`:** the catalog often has several versions of one app, for example `Google Chrome (EXE-x64) | Google Chrome (MSI-x64)`. Intune can't tell which installer was used, so the app is listed against all of them and counted once.
- **Version-specific products:** some catalog products only cover certain versions. An app whose version doesn't fit any of them is listed as unmatched.

macOS results are a best effort:

- Mac apps are only matched against catalog products marked as also available on macOS.
- The catalog's name patterns are written for Windows, so a Mac app with a different name from its Windows version won't be found.
- Mac matches show the product name without installer details, for example `Google Chrome`, and have no product ID.
- Apple's built-in apps (such as `TrackpadIM` or `CoreLocationAgent`) fill up `UnSupportedApps.csv`. Filter on `Platform` to hide them.

### Seeing device names

The default report has no device names. To see which devices have which app, use the per-device report:

```powershell
.\Get-PMPCFoundApps.ps1 -ReportingEndpointReportName AppInvRawData
```

It matches the same products. What changes:

- **Device names:** `MatchedApps.csv` and `UnmatchedApps.csv` get a `DeviceName` column instead of `DeviceCount`.
- **Device counts:** `TotalDevices` counts unique device names, so a device with several versions of an app is counted once. The numbers can be the same as or a little lower than the default report's, and are more accurate. Two devices with the same name count as one.
- **Size:** the report has one row per app per device, so it's much bigger and slower than the default. Read [Large tenants](#large-tenants) before you run it on a large tenant.
- **Mac apps:** the report includes Windows and macOS apps by default. Some people have reported that Intune only returns Windows rows for this report. To include Windows only, add `-AppInvRawData_Filter "Platform eq 'Windows'"`.

### Large tenants

In a tenant with tens of thousands of devices, use the default report. The per-device report will probably be too big for the script to process in PowerShell.

| | Default report (`AppInvAggregate`) | Per-device report (`AppInvRawData`) |
| --- | --- | --- |
| One row per | App version | App per device |
| Device names | No | Yes |
| Device counts | Added up per version, can be a little high | Unique devices |
| Rough size at 100,000 devices | A manageable file | 10 to 30 million rows, a CSV of several GB |
| Best for | Overview and device counts in any tenant | Device names in smaller tenants |

The size estimate assumes 100 to 300 discovered apps per device. It's a rough estimate, not a measurement.

Why the per-device report struggles at that size:

- **Memory:** the script loads the whole file into memory, which takes much more memory than the file size. It may run out of memory or slow right down.
- **Processing:** it writes every row back out to `MatchedApps.csv` and `UnmatchedApps.csv`, and groups millions of rows. Both are slow in PowerShell.
- **Export time:** Intune takes much longer to build the report, and the download is large.

If you need device names in a big tenant:

1. Run the default report first for the overview.
2. Try the per-device report on a smaller or test tenant first, and watch memory use.
3. Limit it to Windows with `-AppInvRawData_Filter "Platform eq 'Windows'"`.
4. Allow more time with `-ReportTimeoutMinutes 180`, and use a machine with plenty of memory.

---

## Get-IntuneReport.ps1

Downloads common Intune reports through Microsoft Graph and saves them as files.

```powershell
.\Get-IntuneReport.ps1
```

By default it downloads these reports:

| Report | What it contains |
| --- | --- |
| `AllAppsList` | Every app in Intune. |
| `AppInstallStatusAggregate` | Install status for each app. |
| `AppInvAggregate` | Discovered apps, one row per app version with a device count. |
| `AppInvRawData` | Discovered apps, one row per app per device. Large in big tenants. |
| `deviceManagement/detectedApps` | Detected apps (`detectedApps.csv`), plus the devices each was found on (`managedDevices_detectedApps.csv`). |

The detected apps report looks up the devices for each app one at a time, so it can take a long time in large tenants.

| Option | What it does |
| --- | --- |
| `-ReportingEndpointReportName <names>` | Chooses which export reports to download, for example `-ReportingEndpointReportName AppInvAggregate`. |
| `-IntuneReportName <names>` | Chooses which other Intune reports to download. Pass `@()` to skip detected apps. |
| `-SavePath <folder>` | Saves the files somewhere other than `%TEMP%\IntuneReports`. |
| `-FormatChoice json` | Saves JSON instead of CSV. |
| `-AuthFlow`, `-TenantId`, `-ClientId`, `-CertThumbprint`, `-ClientSecret` | Sign in with an app registration instead of your own account, as for Get-PMPCFoundApps.ps1. |

Both scripts save to `%TEMP%\IntuneReports` by default, so Get-PMPCFoundApps.ps1 may offer to reuse an `AppInvAggregate` report that Get-IntuneReport.ps1 downloaded.

---

## Get-Win32AppRelationships.ps1

Builds an interactive HTML report of how your Intune apps relate to each other: what each app depends on, what depends on it, what it supersedes and what supersedes it. It follows relationships up to 10 levels deep and opens the report in your browser.

```powershell
# Pick one app from a list
.\Get-Win32AppRelationships.ps1

# Apps matching a name or pattern
.\Get-Win32AppRelationships.ps1 -AppName "Microsoft*"

# All apps
.\Get-Win32AppRelationships.ps1 -AllApps
```

| Option | What it does |
| --- | --- |
| *(no options)* | Shows a list of apps to pick one from (Out-GridView, Windows only). |
| `-AppName <name>` | Finds apps by name. Supports wildcards. Without a wildcard it tries an exact match first, then names containing the text, and asks you to choose if several match. |
| `-AllApps` | Reports on every app. Most complete, but slowest. |
| `-MaxDepth <n>` | How many levels of relationships to follow. Default 10. |
| `-OutputPath <file>` | Saves the report somewhere other than `%TEMP%\Win32AppRelationships.html`. |

In the report, each app with relationships gets a card. Click a related app to jump to its card, filter by name, and choose 1 to 4 columns.

---

## Get-UpdateRingForecast.ps1

Forecasts how app versions move through your update rings, to help plan a staged rollout. It needs no Intune connection and opens an HTML report in your browser.

```powershell
# Defaults: a new version every 20 days, 60-day forecast, rings at 0, 7, 14, 21 and 28 days
.\Get-UpdateRingForecast.ps1

# Weekly releases, 90-day forecast
.\Get-UpdateRingForecast.ps1 -UpdateFrequency 7 -ForecastDays 90

# Four rings: pass an empty value to turn Ring 5 off
.\Get-UpdateRingForecast.ps1 -Ring1Delay 0 -Ring2Delay 7 -Ring3Delay 14 -Ring4Delay 28 -Ring5Delay ""
```

| Option | What it does |
| --- | --- |
| `-UpdateFrequency <days>` | Days between new versions. Default 20. |
| `-ForecastDays <days>` | How far ahead to forecast. Default 60. |
| `-Ring1Delay` to `-Ring5Delay <days>` | Days after release that each ring gets a new version. Defaults 0, 7, 14, 21 and 28. An empty value turns a ring off (rings 2 to 5). |
| `-OutputPath <file>` | Saves the report somewhere other than `%TEMP%\UpdateRingForecast.html`. |

The report shows each release and ring move by day, which version each ring is on, and the maximum number of versions in use at once.

---

## References

- [Intune reports and properties available using Graph API](https://learn.microsoft.com/en-us/intune/device-management/reports/ref-graph-available-reports)
- [Export Intune reports using Graph APIs](https://learn.microsoft.com/en-us/intune/device-management/reports/export-graph-apis)
