require('dotenv').config();
const mongoose = require('mongoose');

const connectDB = async () => {
  try {
    // We will use a mock DB connection string if not provided
    const uri = process.env.MONGO_URI || "mongodb://localhost:27017/ai-soc";
    await mongoose.connect(uri, {
      serverSelectionTimeoutMS: 5000 // 5 seconds timeout
    });
    console.log("MongoDB Connected Successfully");
  } catch (error) {
    console.error("MongoDB Connection Failed:", error.message);
    // don't exit process if we just want to run with mock data
    console.log("Continuing without DB connection - will use mock data if needed.");
  }
};

module.exports = connectDB;
