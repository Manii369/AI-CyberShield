# AI CyberShield

A security workbench that runs on your own computer or online. It checks links, files, websites, servers and software dependencies, shows the evidence behind every verdict, and protects itself while doing so. Built with Flask, SQLite and scikit-learn.

## Start it

You need Python 3.10 or newer. In the project folder on macOS or Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

On Windows, use `py -m venv .venv` and `.venv\Scripts\activate` for the first two lines.

Open <http://127.0.0.1:5000>. The database and the injection classifier are created on the first start. If port 5000 is busy (macOS AirPlay uses it), run `CYBERSHIELD_PORT=5050 python app.py`.

The app opens straight on the dashboard, as the local `demo` user. While sign-in is off, `python app.py` only listens on this computer.

To bring back the sign-in page, put `CYBERSHIELD_REQUIRE_LOGIN=true` in `.env`. These accounts then work:

| Demo user | Password |
| --- | --- |
| `demo` | `CyberShield-Demo-2026!` |
| `analyst` | `LocalLab-Analyst-2026!` |

These passwords are public, so the app refuses to listen on a network while they work. To create your own user, run `flask --app app set-password NAME`. Then put `CYBERSHIELD_DEMO_ACCOUNTS=false` in `.env`, which switches the demo passwords off.

## What each part does

| Page | What really happens |
| --- | --- |
| URL and phishing | 9 structural rules, a model trained on 59,684 addresses, a live phishing list, and an optional visit to the page that looks for risky forms and scripts |
| File analysis | Checks type, hashes, macros, scripts, Windows program structure, PDFs, archives and embedded links, without running the file |
| Website scan | Sends ordinary requests to a site you may test, then grades its certificate, headers, cookies, exposed files and JavaScript libraries |
| IP and domain | Registration data, DNS, mail protection and blocklists |
| Dependencies | Looks up exact versions from `requirements.txt` or `package.json` in the OSV vulnerability database |
| Alerts | Raised by your malicious or suspicious scans and by attacks on this app, and shown on any open page within seconds |
| Reports | Charts and tables from your saved scans, with CSV, JSON and print to PDF |
| Threat intelligence | State of the live lists, and the model's measured quality |
| Assistant | A built-in guide that explains your scans, or Claude if you add a key. Each answer names its source |
| Test Lab and Demo website | Compare the attack rules with the injection classifier, and send simulated attacks to this app |

### Real and simulated

- **Real:** every scan result comes from checks made at that moment. If a source is offline or needs a key, the result says so. With no working source, the verdict is "Unknown", never "safe".
- **Simulated:** the Test Lab samples, the Demo website and its documents, the address on the optional sign-in page, and `data/synthetic_web_requests.csv`. The pages label them.

## API keys

The app works without any key. Copy `.env.example` to `.env` to add them.

| Key | Adds | Cost |
| --- | --- | --- |
| `VIRUSTOTAL_API_KEY` | Results from many antivirus engines | Free for personal use, with limits |
| `ABUSEIPDB_API_KEY` | Abuse reports for IP addresses | Free tier |
| `ANTHROPIC_API_KEY` | Claude answers in the assistant | Paid per use |

Claude uses the model `claude-opus-5-6`, which requires 30-day data retention at Anthropic. Change it with `CYBERSHIELD_ASSISTANT_MODEL`.

## What leaves your computer

| Service | What it receives | When |
| --- | --- | --- |
| GitHub | A download request for the OpenPhish and FireHOL lists | When a list is out of date. Turn off with `CYBERSHIELD_THREAT_FEEDS=false` |
| The site you scan | Ordinary web requests from your address | Page visit or website scan |
| Your DNS resolver | The host name | Page visits, website and domain checks |
| rdap.org and domain registries | The IP address or domain | IP and domain checks |
| osv.dev | Package names and versions | Dependency and website scans |
| VirusTotal | The link, address or file hash, **never the file** | Only with a key |
| AbuseIPDB | The IP address | Only with a key |
| Anthropic | Your question, recent chat and recent scan results | Only with a key |

## The phishing model

`models/url_model.npz` is a logistic regression over character patterns and address features. It was trained on the public [ebubekirbbr/pdd](https://github.com/ebubekirbbr/pdd) dataset: 74,203 addresses, of which 59,684 were used for training and 14,519 for testing. Test domains never appear in training, so the score is not inflated by near copies.

| Measure | Result on 14,519 test addresses |
| --- | --- |
| Accuracy | 90.2% |
| Precision | 87.6% |
| Recall | 87.2% |
| False alarms | 7.8% of legitimate addresses |
| Live check | 231 of 297 links (78%) in the OpenPhish list of 25 December 2026 |

About one legitimate address in thirteen scores as phishing. For that reason the model alone can only produce "Caution", never "Malicious". For example, `irctc.co.in` gets "Caution".

```bash
python -m security.url_model --live-check   # test the saved model on today's phishing links
python -m security.url_model                # download the data and train again
```

The Test Lab classifier is separate. It learns from 180 made-up requests and scored 95.6% on 45 held-out ones. That shows the method and says little about real traffic. It never blocks anything. To repeat the test, run `python -m security.ml_classifier evaluate`.

## Test it

```bash
python -m unittest discover
```

The tests need no internet. They use temporary databases, a local web server and stand-ins for outside services.

### A five-minute demonstration

1. Scan `http://paypa1-secure-login.xyz/verify?id=4821` (a made-up address) with the page visit off. Point out the real domain and the model's reasons.
2. Scan `https://github.com/login` to show a normal result.
3. In File analysis, use the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/), a harmless file made for testing antivirus tools. Your own antivirus may remove it first.
4. In Dependencies, enter `flask==0.12` to see published vulnerabilities.
5. In Demo website, search for `' OR '1'='1`. The request is refused and an alert appears. Online, Render's own firewall stops some other attacks first, such as `' OR 1=1 --`, and shows its own page.
6. Open Reports, then ask the assistant to explain your latest scan.

## Security design

- Scans cannot reach private, local or cloud metadata addresses. Each redirect is checked again, and the connection uses the address that was checked. `CYBERSHIELD_ALLOW_PRIVATE_TARGETS=true` lifts this for your own test server.
- Uploads are read in memory, never run or saved. Archive size and depth are limited.
- Passwords are hashed, forms carry CSRF tokens, SQL uses parameters, output is escaped, and the content security policy allows no inline scripts or styles.
- With sign-in on, users see only their own scans, chats and scan alerts.
- Sign-in attempts, requests and scans are rate limited. The event log never stores submitted values.

## Settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `CYBERSHIELD_HOST`, `CYBERSHIELD_PORT` | `127.0.0.1`, `5000` | Address of the app |
| `CYBERSHIELD_REQUIRE_LOGIN` | `false` | Show the sign-in page |
| `CYBERSHIELD_DEMO_ACCOUNTS` | `true` | Allow the demo passwords |
| `CYBERSHIELD_ALLOW_PRIVATE_TARGETS` | `false` | Allow scans of local servers |
| `CYBERSHIELD_THREAT_FEEDS` | `true` | Download the live lists |
| `CYBERSHIELD_SCAN_LIMIT` | `20` | Scans per user each minute |
| `CYBERSHIELD_RATE_LIMIT`, `CYBERSHIELD_RATE_WINDOW` | `120`, `60` | Requests per client, window in seconds |
| `CYBERSHIELD_FAILED_LOGIN_LIMIT`, `CYBERSHIELD_FAILED_LOGIN_WINDOW` | `5`, `300` | Failed sign-ins, window in seconds |
| `CYBERSHIELD_COOKIE_SECURE` | `false` | Set to `true` behind HTTPS |
| `CYBERSHIELD_SECRET_KEY` | Created in `instance/` | Session signing key |
| `CYBERSHIELD_DATABASE`, `CYBERSHIELD_MODEL_PATH`, `CYBERSHIELD_INSTANCE_DIR` | In `instance/` | Storage locations |

## Put it online

Netlify cannot run this app, because it hosts static pages and short JavaScript, TypeScript or Go functions, not a Python server. `render.yaml` sets the app up on [Render](https://render.com), which can.

1. Push this folder to GitHub, with `render.yaml` at the top level. Leave out `.env`, `.venv` and `instance`.
2. In the Render dashboard choose **New > Blueprint** and select the repository.
3. Open the `onrender.com` address that Render shows. The app opens without a sign-in.

**Anyone with the address can use the app.** Each browser sees only its own scans, alerts and chats, and loses them when its cookies are cleared. Scan limits count by network address. Strangers' scans come from your Render service, so its address gets the blame if somebody misuses the website scan. The assistant always uses the built-in guide, because Claude would cost you money.

To ask for a password instead, set `CYBERSHIELD_REQUIRE_LOGIN` to `"true"` in `render.yaml`, and add `CYBERSHIELD_ADMIN_USER` and `CYBERSHIELD_ADMIN_PASSWORD` (at least 12 characters) under **Environment** in Render.

Add the keys from "API keys" under **Environment** in Render if you want them.

**The free plan forgets your scans.** Render stops a free app after 15 minutes without visitors, and starting again takes about a minute. Each stop erases the database: scans, alerts and chats are lost. To keep them, use a paid instance with a disk. In `render.yaml`, change `plan: free` to `plan: 0.5c-512mb`, add the lines below at the level of `plan`, and add `CYBERSHIELD_DATABASE` with the value `/var/data/cybershield.sqlite3` to `envVars`.

```yaml
    disk:
      name: data
      mountPath: /var/data
      sizeGB: 1
```

`wsgi.py` refuses to start with the demo passwords on, in debug mode, or without a secret key. It also limits the session cookie to HTTPS. Scans made online come from Render's address, not from yours, so "Website scan" cannot reach servers in your home.

## Known limits

- File analysis finds suspicious traits. It does not replace antivirus software and cannot recognise every kind of malware.
- The website scan checks configuration. It does not look for SQL injection or scripting flaws in the target.
- Dependency scans skip packages without an exact version.
- Rate limits live in memory and reset on restart, so the app must run as one server process. `render.yaml` sets this up.
- There is no sign-up, password reset or two-step sign-in.
- Clear old scans yourself, because the app keeps them until you delete them. The event log keeps the latest 10,000 entries.

## Code map

- `wsgi.py`, `render.yaml` public hosting
- `app.py` sign-in, dashboard, Test Lab, Demo website and request protection
- `scans.py` pages for scanners, history, alerts, reports and assistant
- `database.py` tables, users, events and alerts
- `security/` one file for each scanner, model and protection
- `templates/`, `static/` interface
- `tests/` automated tests

The interface uses the Geist typeface, whose licence is in `static/fonts/LICENSE.txt`.
