
# Cyber Threat Intelligence Dashboard

A **Cyber Threat Intelligence (CTI) Dashboard** built using **Flask, MongoDB, Chart.js, and Bootstrap 5** that integrates with **VirusTotal** and **AbuseIPDB** APIs to perform real-time IP or domain threat analysis.  
It helps Security Operations Center (SOC) analysts detect, analyze, and visualize threat data through an interactive web dashboard.



## Objective

The main objective of this project is to design and develop a real-time cyber threat intelligence platform capable of:
- Collecting and analyzing IP or domain threat data using open-source APIs.  
- Visualizing threat statistics using graphical dashboards.  
- Automating data collection and reducing manual analysis.  
- Supporting SOC analysts in identifying malicious indicators efficiently.  



## Features

-  Real-time IP/domain reputation analysis.  
-  MongoDB integration for storing lookup history.  
-  Dashboard visualization with Chart.js .  
-  KPI cards summarizing Clean, Suspicious, and Malicious detections.  
-  Responsive design using Bootstrap 5.  
-  Secure API key management in config.json.  


## Tools and Technologies Used

| Category | Tool / Technology |
|-----------|-------------------|
| **Programming Language** | Python 3.x |
| **Framework** | Flask |
| **Database** | MongoDB |
| **APIs Used** | VirusTotal, AbuseIPDB |
| **Platform** | Windows 11 |
| **IDE / Tools** | Visual Studio Code, PowerShell, MongoDB Compass |


## Steps Followed

###  Step 1: Environment Setup
1. Installed **Python 3.x** and **MongoDB** on your system.  
2. Created a new project directory named CyberThreatIntelligenceDashboard.  
3. Inside it, make a folder called backend.  

###  Step 2: Create and Activate Virtual Environment 

### step 3:Installed pip flask pymongo requests

### step 4:Added configuration file

### step 5:Run the mongodb

### step 6:Run the flask



## Working Process

  1.The user enters an IP address or domain in the dashboard lookup field.

  2.Flask connects with VirusTotal and AbuseIPDB to gather threat data.

  3.The results are analyzed and stored in MongoDB.

  4.Data is visualized on the dashboard using Chart.js graphs and cards.

  5.Results are classified as Clean, Suspicious, or Malicious.
  
## Learning Outcomes

  1.Integration of open-source CTI APIs (VirusTotal, AbuseIPDB).

  2.Backend API handling with Flask.

  3.MongoDB database integration for cybersecurity data.

  4.Dashboard design using Chart.js and Bootstrap.

  5.Practical understanding of Threat Intelligence and SOC workflows.

