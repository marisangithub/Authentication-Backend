const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const dotenv = require('dotenv');
const bcrypt = require('bcryptjs');
const nodemailer = require('nodemailer');

// Load .env
dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());

// ================= MongoDB Connection =================
mongoose
  .connect(process.env.MONGO_URI)
  .then(() => console.log('MongoDB Connected'))
  .catch((err) => console.log(err));

// ================= User Schema =================
const userSchema = new mongoose.Schema({
  name: String,
  email: {
    type: String,
    unique: true,
  },
  password: String,
});

const User = mongoose.model('User', userSchema);

// ================= OTP Schema =================
const otpSchema = new mongoose.Schema({
  email: String,
  otp: String,
  purpose: String, // register or forgot-password
  createdAt: {
    type: Date,
    default: Date.now,
    expires: 300, // OTP expires in 5 minutes
  },
});

const OTP = mongoose.model('OTP', otpSchema);

// ================= Mail Transport =================
const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
});

// ================= Send OTP Function =================
const sendOtpEmail = async (email, otp) => {
  await transporter.sendMail({
    from: process.env.EMAIL_USER,
    to: email,
    subject: 'Your OTP Code',
    html: `
      <h2>Your OTP is: ${otp}</h2>
      <p>This OTP will expire in 5 minutes.</p>
    `,
  });
};

// ================= Default Route =================
app.get('/', (req, res) => {
  res.send('Authentication Backend Running');
});

// ================= Register - Send OTP =================
app.post('/api/auth/register/send-otp', async (req, res) => {
  try {
    const { email } = req.body;

    const existingUser = await User.findOne({ email });

    if (existingUser) {
      return res.status(400).json({ message: 'User already exists' });
    }

    const otp = Math.floor(100000 + Math.random() * 900000).toString();

    await OTP.deleteMany({ email, purpose: 'register' });

    await OTP.create({
      email,
      otp,
      purpose: 'register',
    });

    await sendOtpEmail(email, otp);

    res.json({ message: 'OTP sent successfully' });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// ================= Register - Verify OTP =================
app.post('/api/auth/register/verify-otp', async (req, res) => {
  try {
    const { name, email, password, otp } = req.body;

    const validOtp = await OTP.findOne({
      email,
      otp,
      purpose: 'register',
    });

    if (!validOtp) {
      return res.status(400).json({ message: 'Invalid or expired OTP' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const newUser = new User({
      name,
      email,
      password: hashedPassword,
    });

    await newUser.save();

    await OTP.deleteMany({ email, purpose: 'register' });

    res.json({ message: 'Account created successfully' });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// ================= Login =================
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });

    if (!user) {
      return res.status(400).json({ message: 'User not found' });
    }

    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) {
      return res.status(400).json({ message: 'Incorrect password' });
    }

    res.json({
      message: 'Login successful',
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
      },
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// ================= Forgot Password - Send OTP =================
app.post('/api/auth/forgot-password/send-otp', async (req, res) => {
  try {
    const { email } = req.body;

    const user = await User.findOne({ email });

    if (!user) {
      return res.status(400).json({ message: 'User not found' });
    }

    const otp = Math.floor(100000 + Math.random() * 900000).toString();

    await OTP.deleteMany({ email, purpose: 'forgot-password' });

    await OTP.create({
      email,
      otp,
      purpose: 'forgot-password',
    });

    await sendOtpEmail(email, otp);

    res.json({ message: 'Forgot password OTP sent' });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// ================= Forgot Password - Verify OTP =================
app.post('/api/auth/forgot-password/verify-otp', async (req, res) => {
  try {
    const { email, otp } = req.body;

    const validOtp = await OTP.findOne({
      email,
      otp,
      purpose: 'forgot-password',
    });

    if (!validOtp) {
      return res.status(400).json({ message: 'Invalid or expired OTP' });
    }

    res.json({ message: 'OTP verified successfully' });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// ================= Reset Password =================
app.post('/api/auth/reset-password', async (req, res) => {
  try {
    const { email, otp, newPassword } = req.body;

    const validOtp = await OTP.findOne({
      email,
      otp,
      purpose: 'forgot-password',
    });

    if (!validOtp) {
      return res.status(400).json({ message: 'Invalid or expired OTP' });
    }

    const hashedPassword = await bcrypt.hash(newPassword, 10);

    await User.findOneAndUpdate(
      { email },
      { password: hashedPassword }
    );

    await OTP.deleteMany({ email, purpose: 'forgot-password' });

    res.json({ message: 'Password reset successful' });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// ================= Start Server =================
const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});