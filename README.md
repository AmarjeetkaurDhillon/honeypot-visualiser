Honeypot Visualiser

A real-time attack visualisation dashboard powered by a live Cowrie SSH honeypot deployed on Oracle Cloud. Captures and visualises real attack data from hackers attempting to compromise an internet-facing server.

Built as part of MSc Cyber Security — University of Southampton.
🌐 Live Demo: https://honeypot-visualiser.onrender.com

<img src="dashboard-top.png" width="100%" alt="Honeypot Dashboard Top"/>
<img src="dashboard-bottom.png" width="100%" alt="Honeypot Dashboard Bottom"/>

Real Attack Data Captured
- 9 connection attempts within hours of deployment
- 6 unique attacking IPs from China, Germany, USA, UK
- 1 successful login captured — attacker used root/ankurkudintzi
- SSH scanning tools identified — SSH-2.0-Go and libssh2

Features
- Live SSH honeypot running on Oracle Cloud (Always Free tier)
- Real-time log fetching from remote server via SSH
- Attack timeline chart showing connection patterns
- SSH client fingerprint analysis (HASSH)
- Top attacking IPs with geolocation
- Credential brute force monitoring
- Live login attempt feed with success/failure status
- Commands executed by attackers

Tech Stack
- Python 3, Flask (web framework)
- Cowrie SSH Honeypot (attack capture)
- Oracle Cloud Infrastructure (Always Free VM)
- Chart.js (data visualisation)
- ip-api.com (IP geolocation)
- Bootstrap 5 (frontend)

Architecture
Cowrie honeypot runs on Oracle Cloud server at port 2222.
Real attackers connect and are logged automatically.
Flask dashboard fetches logs via SSH and visualises the data.
Dashboard refreshes live data on demand.

How to Run

1. Deploy Cowrie on a cloud server
2. Clone this repository
3. Create virtual environment and install dependencies
   pip install -r requirements.txt
4. Update SSH key path and server IP in app.py
5. Run the dashboard
   python app.py
6. Open http://127.0.0.1:5000

Author
Amarjeet Kaur Dhillon
MSc Cyber Security — University of Southampton
GitHub: https://github.com/AmarjeetkaurDhillon