# CyberMirror — Smart Cybersecurity Scanning System

A local Flask-based working prototype based on the supplied 7-page project brief. It contains three connected modules:

1. **System Scan** — read-only Windows checks for firewall profiles, Microsoft Defender status, Windows Update service state, and a sample of installed applications.
2. **File Scan** — calculates SHA-256 locally and optionally checks the hash against an existing VirusTotal report. The file itself is not uploaded.
3. **Website Scan** — validates an HTTP/HTTPS URL and optionally checks an existing VirusTotal URL report. The website is not opened or executed.

The app also stores scan history in SQLite and creates downloadable text reports.

## Requirements

- Windows 10/11 recommended for the System Scan module.
- Python 3.10 or newer.
- Internet access only to install dependencies and use optional VirusTotal lookups.
- VirusTotal API key is optional.

## Easiest way to run on Windows

1. Extract the ZIP file.
2. Open the extracted `CyberMirror` folder.
3. Double-click `run_windows.bat`.
4. Wait while Python creates a virtual environment and installs dependencies.
5. When the terminal says the app is running, open **http://127.0.0.1:5000** in Chrome or Edge.
6. Keep the terminal window open while using CyberMirror.
7. To stop the server, click the terminal and press `Ctrl + C`.

If Windows blocks the batch file, right-click it and choose **Run** or follow the manual VS Code steps below.

## Run through VS Code

1. Install Python 3.10+ from https://www.python.org/downloads/ and select **Add Python to PATH** during installation.
2. Open VS Code.
3. Select **File → Open Folder** and choose the extracted `CyberMirror` folder.
4. Open **Terminal → New Terminal**.
5. Run these commands one by one:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python app.py
```

6. Open **http://127.0.0.1:5000** in your browser.

If PowerShell blocks environment activation, run the app without activation:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

## Optional VirusTotal integration

1. Create/sign in to a VirusTotal account and obtain an API key from your account profile.
2. In the project folder, make a copy of `.env.example` and name the copy `.env` (or simply set an environment variable).
3. Add the key after `VIRUSTOTAL_API_KEY=`.
4. Before starting the app, set the key in PowerShell for the current terminal session:

```powershell
$env:VIRUSTOTAL_API_KEY="YOUR_PRIVATE_API_KEY"
python app.py
```

Do not share your API key, commit it to GitHub, or include it in screenshots. The app does not automatically upload the selected file or submit a URL to VirusTotal. It queries existing reputation records only. API quotas and access restrictions apply.

## What the risk labels mean

- **HIGH** — a configured reputation lookup returned one or more malicious detections, or a Windows security check found a disabled protection profile.
- **REVIEW** — a reputation lookup returned suspicious detections, or some checks need review.
- **LOW** — available checks did not report a high-priority issue. This is not a guarantee of safety.
- **UNKNOWN** — no reputation record was available, the API was not configured, or the result could not be established.

A valid URL does not mean that the website is safe. A SHA-256 hash identifies file contents; it does not itself detect malware. VirusTotal results are based on participating vendors and can contain false positives or miss new threats.

## System Scan limitations

- System Scan uses read-only PowerShell queries and is designed for Windows.
- On macOS/Linux, System Scan will show that Windows checks are unavailable; File and Website modules can still be used.
- The Windows Update check reports the Windows Update service state, not a complete list of pending updates.
- Installed applications shows up to 30 names as a quick inventory sample.
- Some checks may be unavailable without suitable Windows components or permissions.

## Data and privacy

- Scan history is stored in `cybermirror.db` in this folder.
- File content is temporarily saved only to calculate its hash and is removed after the scan.
- Only the hash is sent to VirusTotal for file reputation lookup.
- URL reputation checks use the URL identifier against VirusTotal; the app does not browse to the site.
- Reports are generated in the `reports` folder.

## Troubleshooting

- **`py` is not recognized:** install Python and reopen VS Code/terminal.
- **Port 5000 already in use:** close the other app using port 5000, then retry.
- **VirusTotal unavailable:** verify the key, internet connection, account/API quota, and try later. Scanning still works locally without the API.
- **PowerShell checks unavailable:** run on Windows and try opening VS Code normally; do not disable security protections.

## Project structure

```text
CyberMirror/
├── app.py
├── requirements.txt
├── run_windows.bat
├── .env.example
├── README.md
├── cybermirror.db       (created automatically on first run)
├── templates/
│   └── index.html
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── app.js
└── reports/             (downloadable reports are saved here)
```

**Project status:** Functional academic prototype. It provides basic checks and reputation lookups; it is not a replacement for endpoint protection, antivirus software, or a professional security audit.
