require('dotenv').config();
const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const cookieParser = require('cookie-parser');
const cors = require('cors');

const app = express();
app.use(express.json());
app.use(cookieParser());
const http = require('http').createServer(app);
const { Server } = require('socket.io');
app.use(cors({
  origin: true,
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With']
}));

const io = new Server(http, {
  cors: {
    origin: '*',
    methods: ['GET', 'POST'],
    credentials: true,
    transports: ['websocket', 'polling']
  }
});

// ===========================
// MYSQL CONNECTION
// ===========================
const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASS,
  database: process.env.DB_NAME,
  waitForConnections: true,
  connectionLimit: 10,
});

// ===========================
// NODEMAILER CONFIG
// ===========================
const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

// ===========================
// HELPERS
// ===========================
function generateCode() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

async function sendEmailCode(email, code, type) {
  const subject = type === 'register' ? 'Your MyChatApp verification code' : 'MyChatApp password reset code';
  const text = `Your code is: ${code}\nThis code expires in 5 minutes.`;
  await transporter.sendMail({
    from: process.env.EMAIL_FROM,
    to: email,
    subject,
    text,
  });
}

async function createAndSendCode(email, type) {
  const code = generateCode();
  const expiresAt = new Date(Date.now() + 5 * 60 * 1000); // 5 min
  const conn = await pool.getConnection();
  try {
    await conn.execute(
      `INSERT INTO email_verifications (email, code, type, expires_at) VALUES (?, ?, ?, ?)`,
      [email, code, type, expiresAt]
    );
    await sendEmailCode(email, code, type);
  } finally {
    conn.release();
  }
}

// ===========================
// AUTH MIDDLEWARE
// ===========================
function verifyToken(req, res, next) {
  const token = req.cookies.token || req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Unauthorized' });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ message: 'Invalid token' });
  }
}

// ===========================
// AUTH ROUTES
// ===========================

// Check username availability
app.get('/api/auth/check-username/:username', async (req, res) => {
  const { username } = req.params;
  const [rows] = await pool.query('SELECT id FROM users WHERE username=?', [username]);
  res.json({ available: rows.length === 0 });
});

// Register init
app.post('/api/auth/register-init', async (req, res) => {
  const { fullName, username, email, password } = req.body;
  if (!fullName || !username || !email || !password)
    return res.status(400).json({ message: 'Missing fields' });

  const [existsEmail] = await pool.query(`SELECT id FROM users WHERE email = ?`, [email]);
  if (existsEmail.length) return res.status(400).json({ message: 'Email already registered' });

  const [existsUsername] = await pool.query(`SELECT id FROM users WHERE username = ?`, [username]);
  if (existsUsername.length) return res.status(400).json({ message: 'Username already taken' });

  await createAndSendCode(email, 'register');
  res.json({ message: 'Verification code sent to email' });
});

// Register verify
app.post('/api/auth/register-verify', async (req, res) => {
  const { fullName, username, email, password, code } = req.body;
  const conn = await pool.getConnection();
  try {
    const [verifs] = await conn.execute(
      `SELECT * FROM email_verifications WHERE email=? AND code=? AND type='register' ORDER BY created_at DESC LIMIT 1`,
      [email, code]
    );
    const v = verifs[0];
    if (!v) return res.status(400).json({ message: 'Invalid code' });
    if (v.used) return res.status(400).json({ message: 'Code already used' });
    if (new Date(v.expires_at) < new Date()) return res.status(400).json({ message: 'Code expired' });

    const hash = await bcrypt.hash(password, 10);
    await conn.execute(
      `INSERT INTO users (full_name, username, email, password_hash) VALUES (?, ?, ?, ?)`,
      [fullName, username, email, hash]
    );
    await conn.execute(`UPDATE email_verifications SET used=1 WHERE id=?`, [v.id]);
    res.json({ message: 'Account created' });
  } finally {
    conn.release();
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  const { identifier, password } = req.body; // identifier can be email or username
  const [rows] = await pool.query(
    `SELECT * FROM users WHERE email=? OR username=? LIMIT 1`,
    [identifier, identifier]
  );
  const user = rows[0];
  if (!user) return res.status(400).json({ message: 'Invalid credentials' });

  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) return res.status(400).json({ message: 'Invalid credentials' });

  // Store email, full_name, username in token
  const token = jwt.sign(
    { id: user.id, email: user.email, full_name: user.full_name, username: user.username },
    process.env.JWT_SECRET,
    { expiresIn: '7d' }
  );

  res.cookie('token', token, { httpOnly: true, sameSite: 'lax', secure: false, maxAge: 7 * 24 * 3600 * 1000 });
  res.json({ message: 'Logged in', name: user.full_name, email: user.email, username: user.username });
});



// Logout
app.post('/api/auth/logout', (req, res) => {
  res.clearCookie('token');
  res.json({ message: 'Logged out' });
});

// Forgot password init
app.post('/api/auth/forgot-init', async (req, res) => {
  const { email } = req.body;
  const [users] = await pool.query('SELECT id FROM users WHERE email=?', [email]);
  if (!users.length) return res.json({ message: 'If the email exists, a code will be sent' });

  await createAndSendCode(email, 'forgot');
  res.json({ message: 'Verification code sent to email' });
});

// Forgot password verify
app.post('/api/auth/forgot-verify', async (req, res) => {
  const { email, code, newPassword } = req.body;
  const conn = await pool.getConnection();
  try {
    const [verifs] = await conn.execute(
      `SELECT * FROM email_verifications WHERE email=? AND code=? AND type='forgot' ORDER BY created_at DESC LIMIT 1`,
      [email, code]
    );
    const v = verifs[0];
    if (!v) return res.status(400).json({ message: 'Invalid code' });
    if (v.used) return res.status(400).json({ message: 'Code already used' });
    if (new Date(v.expires_at) < new Date()) return res.status(400).json({ message: 'Code expired' });

    const hash = await bcrypt.hash(newPassword, 10);
    await conn.execute(`UPDATE users SET password_hash=? WHERE email=?`, [hash, email]);
    await conn.execute(`UPDATE email_verifications SET used=1 WHERE id=?`, [v.id]);
    res.json({ message: 'Password updated' });
  } finally {
    conn.release();
  }
});

// ===========================
// CONTACTS AND MESSAGES ROUTES
// ===========================

// Get all contacts for logged-in user
// Get contacts list
// Get all contacts for logged-in user with last message and online status
app.get('/api/contacts', verifyToken, async (req, res) => {
  const userId = req.user.id;

  try {
    const [rows] = await pool.query(`
      SELECT 
        u.id,
        u.full_name AS name,
        u.username,
        u.avatar_url,
        m.message_text AS lastMessage,
        m.created_at AS lastMessageAt
      FROM users u
      INNER JOIN contacts c ON (c.user_id = ? AND c.contact_id = u.id)
      LEFT JOIN (
        SELECT m1.*
        FROM messages m1
        INNER JOIN (
          SELECT 
            LEAST(sender_id, receiver_id) AS u1,
            GREATEST(sender_id, receiver_id) AS u2,
            MAX(created_at) AS max_time
          FROM messages
          GROUP BY u1, u2
        ) m2 ON ((m1.sender_id = m2.u1 AND m1.receiver_id = m2.u2)
               OR (m1.sender_id = m2.u2 AND m1.receiver_id = m2.u1))
               AND m1.created_at = m2.max_time
      ) m ON ( (m.sender_id = u.id AND m.receiver_id = ?) OR (m.sender_id = ? AND m.receiver_id = u.id) )
      ORDER BY m.created_at DESC
    `, [userId, userId, userId]);

    res.json(rows);
  } catch (err) {
    console.error('Error loading contacts:', err);
    res.status(500).json({ message: 'Server error' });
  }
});






// Add new contact
// Add contact
app.post('/api/contacts/add', verifyToken, async (req, res) => {
  const { username } = req.body;
  const userId = req.user.id;

  if (!username) return res.status(400).json({ message: 'Missing username' });

  const [[contact]] = await pool.query(
    `SELECT id FROM users WHERE username = ? LIMIT 1`,
    [username]
  );
  if (!contact) return res.status(404).json({ message: 'User not found' });
  if (contact.id === userId)
    return res.status(400).json({ message: 'You cannot add yourself' });

  try {
    // 1️⃣ Check if either relationship already exists
    const [exists] = await pool.query(
      `SELECT * FROM contacts 
       WHERE (user_id = ? AND contact_id = ?) 
          OR (user_id = ? AND contact_id = ?)`,
      [userId, contact.id, contact.id, userId]
    );
    if (exists.length > 0)
      return res.status(400).json({ message: 'Contact already added' });

    // 2️⃣ Insert both rows
    await pool.query(
      `INSERT INTO contacts (user_id, contact_id) VALUES (?, ?), (?, ?)`,
      [userId, contact.id, contact.id, userId]
    );

    res.json({ message: 'Contact added successfully' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});


// Send a new message
app.post('/api/messages/send', verifyToken, async (req, res) => {
  const senderId = req.user.id;
  const { receiverId, message } = req.body;

  if (!receiverId || !message.trim()) return res.status(400).json({ message: 'Missing fields' });

  // Check block status
  const [[blocked]] = await pool.query(
    `SELECT * FROM blocked_users WHERE 
      (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)`,
    [senderId, receiverId, receiverId, senderId]
  );

  if (blocked) {
    return res.status(403).json({ message: 'Message not sent. User is blocked.' });
  }

  await pool.query(
    'INSERT INTO messages (sender_id, receiver_id, message_text) VALUES (?, ?, ?)',
    [senderId, receiverId, message.trim()]
  );

  res.json({ message: 'Message sent' });
});

// ===========================
// Search and Add Contact by Username or Email
// ===========================
app.post('/api/contacts/search-and-add', verifyToken, async (req, res) => {
  const { query } = req.body;
  const userId = req.user.id;

  if (!query)
    return res.status(400).json({ message: 'Missing search query' });

  const conn = await pool.getConnection();
  try {
    // 1️⃣ Find user by username or email
    const [users] = await conn.query(
      `SELECT id, full_name, email, username FROM users 
       WHERE username = ? OR email = ? LIMIT 1`,
      [query, query]
    );

    if (users.length === 0)
      return res.status(404).json({ message: 'User not found' });

    const target = users[0];

    // 2️⃣ Prevent adding yourself
    if (target.id === userId)
      return res.status(400).json({ message: 'You cannot add yourself' });

    // 3️⃣ Check if already a contact
    const [exists] = await conn.query(
      `SELECT * FROM contacts WHERE user_id = ? AND contact_id = ?`,
      [userId, target.id]
    );

    if (exists.length > 0)
      return res.status(400).json({ message: 'This user is already in your contacts' });

    // 4️⃣ Add new contact
    await conn.query(
      `INSERT INTO contacts (user_id, contact_id) VALUES (?, ?)`,
      [userId, target.id]
    );

    res.json({
      message: 'Contact added successfully',
      contact: {
        id: target.id,
        full_name: target.full_name,
        email: target.email,
        username: target.username
      }
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  } finally {
    conn.release();
  }
});

// Fix the delete endpoint to accept DELETE requests with body
app.delete('/api/messages/:messageId', verifyToken, async (req, res) => {
  const userId = req.user.id;
  const messageId = req.params.messageId; // Get from URL params

  if (!messageId) {
    return res.status(400).json({ message: 'Message ID is required' });
  }

  try {
    const [rows] = await pool.query('SELECT * FROM messages WHERE id = ?', [messageId]);
    const message = rows[0];
    if (!message) return res.status(404).json({ message: 'Message not found' });

    if (message.sender_id !== userId) return res.status(403).json({ message: 'Not allowed' });

    const twoDaysAgo = new Date();
    twoDaysAgo.setDate(twoDaysAgo.getDate() - 2);
    if (new Date(message.created_at) < twoDaysAgo) {
      return res.status(403).json({ message: 'Cannot delete message older than 2 days' });
    }

    await pool.query('DELETE FROM messages WHERE id = ?', [messageId]);

    const deleteData = {
      messageId: parseInt(messageId),
      senderId: message.sender_id,
      receiverId: message.receiver_id
    };

    // Emit socket event for real-time updates
    io.to(message.sender_id.toString()).emit('message-deleted', deleteData);
    io.to(message.receiver_id.toString()).emit('message-deleted', deleteData);

    res.json({ message: 'Message deleted' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

app.post('/api/contacts/block', verifyToken, async (req, res) => {
  const blockerId = req.user.id;
  const { blockedId } = req.body;

  await pool.query(`INSERT INTO blocked_users (blocker_id, blocked_id) VALUES (?, ?)`, [blockerId, blockedId]);
  res.json({ message: 'User blocked' });
});


app.post('/api/contacts/unblock', verifyToken, async (req, res) => {
  const blockerId = req.user.id;
  const { blockedId } = req.body;

  await pool.query(`DELETE FROM blocked_users WHERE blocker_id=? AND blocked_id=?`, [blockerId, blockedId]);
  res.json({ message: 'User unblocked' });
});




// Get messages between logged-in user and a specific contact
app.get('/api/messages/:contactId', verifyToken, async (req, res) => {
  const userId = req.user.id;
  const contactId = req.params.contactId;

  try {
    const [messages] = await pool.query(
      `SELECT * FROM messages 
       WHERE (sender_id = ? AND receiver_id = ?) 
          OR (sender_id = ? AND receiver_id = ?)
       ORDER BY created_at ASC`,
      [userId, contactId, contactId, userId]
    );

    res.json(messages);
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Get logged-in user info
app.get('/api/auth/me', verifyToken, async (req, res) => {
  const userId = req.user.id;
  const [rows] = await pool.query(
    'SELECT id, full_name, username, email, avatar_url FROM users WHERE id = ?',
    [userId]
  );
  if (!rows.length) return res.status(404).json({ message: 'User not found' });
  res.json(rows[0]);
});


// Get blocked users info
app.get('/api/contacts/blocked-users', verifyToken, async (req, res) => {
  const userId = req.user.id;
  
  try {
    // Users I blocked
    const [iBlocked] = await pool.query(
      'SELECT blocked_id FROM blocked_users WHERE blocker_id = ?',
      [userId]
    );
    
    // Users who blocked me
    const [blockedMe] = await pool.query(
      'SELECT blocker_id FROM blocked_users WHERE blocked_id = ?',
      [userId]
    );
    
    res.json({
      iBlocked: iBlocked.map(row => row.blocked_id),
      blockedMe: blockedMe.map(row => row.blocker_id)
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});


// ===========================
// SERVER START
// ===========================
// Map to track online users
const onlineUsers = new Map();

// Socket.IO connection
// Socket.IO connection
io.on('connection', (socket) => {
  console.log('New client connected:', socket.id);
  
  // Get userId from handshake query and join their room
  const { userId } = socket.handshake.query;
  if (userId) {
    console.log(`User ${userId} joined their room`);
    socket.join(userId.toString());
    socket.userId = userId;
  }

  // Store userId on socket and track online users
  socket.on('user-online', (userId) => {
    socket.userId = userId;
    if (!onlineUsers.has(userId)) onlineUsers.set(userId, new Set());
    onlineUsers.get(userId).add(socket.id);
    
    // Join user's room
    socket.join(userId.toString());
    
    console.log(`User ${userId} is online`);
    io.emit('user-online', userId);
    io.emit('online-users', Array.from(onlineUsers.keys()));
  });

  // Send message in real-time
  socket.on('send-message', async ({ senderId, receiverId, messageText }) => {
    console.log('send-message received:', { senderId, receiverId, messageText });
    
    if (!messageText?.trim()) return;

    // Check if blocked
    try {
      const [[blocked]] = await pool.query(
        `SELECT * FROM blocked_users 
         WHERE (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)`,
        [senderId, receiverId, receiverId, senderId]
      );

      if (blocked) {
        console.log('Message blocked between', senderId, 'and', receiverId);
        // Notify sender
        io.to(senderId.toString()).emit('blocked-message', { receiverId });
        return;
      }

      const [result] = await pool.query(
        'INSERT INTO messages (sender_id, receiver_id, message_text) VALUES (?, ?, ?)',
        [senderId, receiverId, messageText.trim()]
      );

      const message = {
        id: result.insertId,
        sender_id: parseInt(senderId),
        receiver_id: parseInt(receiverId),
        message_text: messageText,
        created_at: new Date()
      };

      console.log('Message inserted, emitting to:', {
        receiver: receiverId.toString(),
        sender: senderId.toString()
      });

      // Emit to receiver
      io.to(receiverId.toString()).emit('receive-message', message);
      console.log(`Emitted to receiver ${receiverId}`);
      
      // Also emit to sender (this replaces the temporary message with the real one)
      io.to(senderId.toString()).emit('receive-message', message);
      console.log(`Emitted to sender ${senderId}`);

    } catch (error) {
      console.error('Error in send-message:', error);
    }
  });

  // User disconnect
  socket.on('disconnect', () => {
    console.log('Client disconnected:', socket.id);
    const { userId } = socket;
    if (!userId) return;

    const userSockets = onlineUsers.get(userId);
    if (userSockets) {
      userSockets.delete(socket.id);
      if (userSockets.size === 0) {
        onlineUsers.delete(userId);
        io.emit('user-offline', userId);
      }
    }

    io.emit('online-users', Array.from(onlineUsers.keys()));
  });

  socket.on('delete-message', async ({ messageId, receiverId }) => {
  console.log('delete-message:', { messageId, receiverId });
  
  try {
    // First get the message details before deleting
    const [messageRows] = await pool.query('SELECT * FROM messages WHERE id = ?', [messageId]);
    const message = messageRows[0];
    
    if (!message) {
      console.log('Message not found for deletion');
      return;
    }

    // Delete the message
    await pool.query('DELETE FROM messages WHERE id = ?', [messageId]);
    
    // Simple delete data - just notify about the deletion
    const deleteData = {
      messageId: parseInt(messageId),
      senderId: message.sender_id,
      receiverId: message.receiver_id
    };

    console.log('Emitting message-deleted with data:', deleteData);
    
    // Notify both users about the deletion
    io.to(message.sender_id.toString()).emit('message-deleted', deleteData);
    io.to(message.receiver_id.toString()).emit('message-deleted', deleteData);
    
  } catch (error) {
    console.error('Error in delete-message:', error);
  }
});

  socket.on('block-user', async ({ blockerId, blockedId }) => {
  console.log('block-user:', { blockerId, blockedId });
  
  try {
    // Check if the blocked user has already blocked the blocker
    const [existingBlock] = await pool.query(
      'SELECT * FROM blocked_users WHERE blocker_id = ? AND blocked_id = ?',
      [blockedId, blockerId]
    );
    
    // Only notify the blocked user if they haven't already blocked the blocker
    if (existingBlock.length === 0) {
      io.to(blockedId.toString()).emit('user-blocked-you', { blockerId });
    }
    
    // Always notify the blocker for immediate UI update
    io.to(blockerId.toString()).emit('block-status-updated', { 
      blockedId, 
      action: 'blocked' 
    });
  } catch (error) {
    console.error('Error in block-user:', error);
  }
});

  socket.on('unblock-user', async ({ blockerId, blockedId }) => {
  console.log('unblock-user:', { blockerId, blockedId });
  
  try {
    // Check if the unblocked user has already blocked the unblocker
    const [existingBlock] = await pool.query(
      'SELECT * FROM blocked_users WHERE blocker_id = ? AND blocked_id = ?',
      [blockedId, blockerId]
    );
    
    // Only notify the unblocked user if they haven't already blocked the unblocker
    if (existingBlock.length === 0) {
      io.to(blockedId.toString()).emit('user-unblocked-you', { blockerId });
    }
    
    // Always notify the unblocker for immediate UI update
    io.to(blockerId.toString()).emit('block-status-updated', { 
      blockedId, 
      action: 'unblocked' 
    });
  } catch (error) {
    console.error('Error in unblock-user:', error);
  }
});

// In your server code, update the call handling:
socket.on('call-request', async (data) => {
  const { callerId, receiverId, callType, offer } = data;
  console.log('Call request:', { callerId, receiverId, callType });

  try {
    const [[blocked]] = await pool.query(
      `SELECT * FROM blocked_users WHERE 
        (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)`,
      [callerId, receiverId, receiverId, callerId]
    );

    if (blocked) {
      socket.emit('call-rejected', { callerId });
      return;
    }

    console.log('Sending call request to receiver:', receiverId);
    io.to(receiverId.toString()).emit('incoming-call', {
      callerId,
      callType,
      offer  // Pass the offer object directly
    });
  } catch (error) {
    console.error('Error in call-request:', error);
  }
});

socket.on('call-accepted', (data) => {
  const { callerId, answer } = data;
  console.log('Call accepted, sending answer to caller:', callerId);
  
  io.to(callerId.toString()).emit('call-accepted', {
    answer  // Pass the answer object directly
  });
});

socket.on('ice-candidate', (data) => {
  const { targetUserId, candidate } = data;
  
  if (targetUserId) {
    io.to(targetUserId.toString()).emit('ice-candidate', {
      candidate  // Pass candidate directly
    });
  }
});

socket.on('call-accepted', (data) => {
  const { callerId, answer } = data;
  console.log('Call accepted by receiver, sending answer to caller:', callerId);
  
  // Send answer to caller with the answer
  io.to(callerId.toString()).emit('call-accepted', {
    answer  // Pass the answer as-is
  });
});

socket.on('call-accepted', (data) => {
  const { callerId, answer } = data;
  console.log('Call accepted by:', callerId);
  
  // Send answer to caller
  io.to(callerId.toString()).emit('call-accepted', {
    answer
  });
});

socket.on('call-rejected', (data) => {
  const { callerId } = data;
  console.log('Call rejected by:', callerId);
  
  // Notify caller
  io.to(callerId.toString()).emit('call-rejected');
});

socket.on('end-call', (data) => {
  const { targetUserId } = data;
  console.log('Ending call with:', targetUserId);
  
  if (targetUserId) {
    // Notify other user
    io.to(targetUserId.toString()).emit('call-ended');
  }
});

socket.on('ice-candidate', (data) => {
  const { targetUserId, candidate } = data;
  
  // Check if targetUserId exists before trying to emit
  if (targetUserId) {
    // Relay ICE candidate to other user
    io.to(targetUserId.toString()).emit('ice-candidate', {
      candidate
    });
  } else {
    console.warn('ice-candidate received without targetUserId:', data);
  }
});
});




// Start HTTP server
const PORT = process.env.PORT || 4000;
http.listen(PORT, () => console.log(`✅ Server running with Socket.IO on port ${PORT}`));