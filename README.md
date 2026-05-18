# AI SOC Web App

## Setup Instructions

1. **Install Dependencies**: 
   Ensure you are in the project folder (`TI-SOC`), then run:
   ```bash
   npm install
   ```
2. **Environment Variables**:
   In the root directory, there is a `.env` file. Fill in your keys:
   - `GROQ_API_KEY`: Groq / Llama3 key for log analysis
   - `VIRUSTOTAL_API_KEY`: API key from virustotal.com
   - `MONGO_URI`: Your MongoDB connection string

3. **Start the application**:
   Run the following command:
   ```bash
   node server/server.js
   ```

4. **Access UI**:
   Open a browser and navigate to `http://localhost:5000`.

## Notes
- If `MONGO_URI` fails (e.g. MongoDB is not running locally), the backend will gracefully handle the connection error and proceed with mock data generation for UI demonstration.
- Firebase Auth relies on the config in `client/index.html`. If not configured, mock auth seamlessly redirects to the dashboard.
