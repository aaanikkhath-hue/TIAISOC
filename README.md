# TI-SOC – Threat Intelligence & Security Operations Platform

## Project Overview

TI-SOC is a security operations platform designed to bring threat intelligence and AI-assisted log analysis into one application. It integrates external threat intelligence services with a backend system to support security investigation and monitoring.

The project combines Node.js, MongoDB, VirusTotal, and Groq-powered Llama 3 to demonstrate how different technologies can work together in a security analysis environment.

## Technologies Used

- **Backend:** Node.js
- **Database:** MongoDB
- **AI Integration:** Groq API (Llama 3)
- **Threat Intelligence:** VirusTotal API
- **Authentication:** Firebase Authentication
- **Frontend:** JavaScript and HTML

## Key Integrations

- **AI-Assisted Log Analysis:** Uses Groq's Llama 3 model to support analysis of security logs.
- **Threat Intelligence Lookup:** Integrates the VirusTotal API to retrieve threat intelligence information.
- **Data Management:** Uses MongoDB to manage application data.
- **User Authentication:** Includes Firebase Authentication configuration for user access.
- **Demo Support:** Provides mock data functionality when a live MongoDB connection is unavailable.

## Project Structure

The application includes a client-side interface and a Node.js backend responsible for handling application functionality and external service integrations.

## Setup Instructions

1. Clone or download the repository.
2. Navigate to the project folder.
3. Install dependencies:

   `npm install`

4. Configure the environment variables in the `.env` file:

   - `GROQ_API_KEY`
   - `VIRUSTOTAL_API_KEY`
   - `MONGO_URI`

5. Start the application:

   `node server/server.js`

6. Open the application using the configured local frontend address.

## Future Improvements

- Expand security event monitoring capabilities.
- Improve threat intelligence correlation.
- Add detailed security analysis and reporting features.
- Enhance dashboard functionality and visualization.
