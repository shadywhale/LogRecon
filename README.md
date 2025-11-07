# 🛡️ LogRecon: IOC Triage & Threat Correlation Engine

A lightweight, responsive, performance-focused tool for ingesting threat intelligence (IOCs) and performing rapid correlation against local security logs. Built for speed, clarity and modularity, it helps analysts detect malicious activity and prioritize incident triage.

## 🎯 Live Demo

- [LogRecon](https://logrecon.netlify.app/) on Netlify.
- To help you explore the app, I've included mock logs right here in the repository - mock-clf.log, mock-custom.log, mock-json.log and mock-syslog.log.
  
LogRecon Static Laptop View

![LogRecon Static Laptop View](/media/logrecon-static-laptop-view.png)

LogRecon Search Laptop View

![LogRecon Search Laptop View](/media/logrecon-search-laptop-view.png)

LogRecon Analysis Laptop View

![LogRecon Analysis Laptop View](/media/logrecon-analysis-laptop-view.png)

LogRecon Search Mobile View

![LogRecon Search Mobile View](/media/logrecon-search-mobile-view.png)

LogRecon Analysis Mobile View

![LogRecon Analysis Mobile View](/media/logrecon-analysis-mobile-view.png)


## 🧰 Tech Stack

- ***Frontend***: HTML5, Tailwind CSS, Vanilla JavaScript
- ***IOC Engine***: JavaScript `Set` for O(1) threat matching, deduplication logic    
- ***Log Parsing***: Regex-based extractors for CLF, syslog, JSON, fallback formats 
- ***Security***: Output sanitization 
- ***Deployment***: Hosted on Netlify
- ***License***: MIT License  

## 🚀 Key Features

- ✅ Sample data preloaded for quick validation  
- ✅ SOC-themed UI — dark-mode interface for analyst-friendly workflows  
- ✅ Correlated Event Triage — real-time match highlighting for incident prioritization  
- ✅ Optimized Matching — $O(1)$ time complexity via JavaScript `Set` for fast correlation  
- ✅ Log Normalization/Parsing — regex-powered IP extraction across diverse log formats  
- ✅ Threat Intelligence Ingestion — paste or upload IP-based IOCs for instant analysis  
  
## 🧠 How It Works

1. User pastes or uploads IP-based IOCs  
2. User pastes firewall, syslog or access logs  
3. Clicks **Process IOCs** to load threat feed  
4. Clicks **Run Triage** to begin correlation  
5. Engine scans each log line:  
   - Extracts source IP using format-aware regex  
   - Compares against IOC feed using `Set` for O(1) matching  
   - Flags matched events with line number and context  
6. Results rendered with Tailwind-styled match alerts  

## 📦 How to Use

1. Clone or download the repo  
2. Open `index.html` in your browser  
3. Paste IOCs into the **Threat Feed** panel  
4. Paste logs or upload a `.log`/`.txt` file  
5. Click **Process IOCs**, then **Run Triage**  

## 🧪 Sample Use Cases

- Match firewall logs against known malicious IPs  
- Triage syslog entries for IOC correlation  
- Detect suspicious access attempts in web logs  
- Highlight matched events for analyst review  
- Validate threat feeds with sample log data  

## 👨‍💻 Author

**shadywhale** – SOC workflow optimizer, DFIR toolsmith and modular architecture enthusiast. Passionate about building triage engines that empower analysts to detect threats faster and smarter.


## 🌐 Explore My Security Toolkit

- [LogSentinel](https://logsentinel.netlify.app/) on Netlify

- [LogSentinel](https://github.com/shadywhale/LogSentinel/) on Github

- [dfir-analyzer](https://dfir-analyzer.vercel.app/) on Vercel

- [dfir-analyzer](https://github.com/shadywhale/dfir-analyzer) on Github
