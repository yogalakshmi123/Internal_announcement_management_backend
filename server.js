const express = require('express')
const mongoose = require('mongoose')
const cors = require('cors')
const bcrypt = require('bcryptjs')
const jwt = require('jsonwebtoken')

const app = express()


app.use(express.json())
app.use(cors())


const JWT_SECRET = 'ajit7680knskjxh'


mongoose.connect('mongodb+srv://y96997306_db_user:wjrEcBa2aPfnxRJ3@cluster0.6cmxif3.mongodb.net/?appName=Cluster0')
.then(() => console.log('MongoDB Connected'))
.catch((err) => console.log('MongoDB Connection Error:', err))

// User Schema with Employee ID
const userSchema = new mongoose.Schema({
    employeeId: {
        type: String,
        required: true,
        unique: true
    },
    username: {
        type: String,
        required: true
    },
    password: {
        type: String,
        required: true
    },
    role: {
        type: String,
        enum: ['user', 'admin'],
        default: 'user'
    }
}, { timestamps: true })

// Announcement Schema
const announcementSchema = new mongoose.Schema({
    title: {
        type: String,
        required: true
    },
    content: {
        type: String,
        required: true
    },
    postedBy: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'users',
        required: true
    },
    postDate: {
        type: Date,
        default: Date.now
    },
    expiryDate: {
        type: Date,
        required: true
    }
}, { timestamps: true })


const User = mongoose.model('users', userSchema)
const Announcement = mongoose.model('announcements', announcementSchema)


const verifyToken = (req, res, next) => {
    const token = req.headers['authorization']?.split(' ')[1]

    if (!token) {
        return res.status(403).json({ message: 'No token provided' })
    }

    jwt.verify(token, JWT_SECRET, (err, decoded) => {
        if (err) {
            return res.status(401).json({ message: 'Invalid token' })
        }
        req.userId = decoded.id
        req.employeeId = decoded.employeeId
        req.userRole = decoded.role
        next()
    })
}


const verifyAdmin = (req, res, next) => {
    if (req.userRole !== 'admin') {
        return res.status(403).json({ message: 'Admin access required' })
    }
    next()
}


app.post('/api/signup', async (req, res) => {
    try {
        const { employeeId, username, password } = req.body

        if (!employeeId || !username || !password) {
            return res.status(400).json({ message: 'All fields are required' })
        }

        const existingUser = await User.findOne({ employeeId })
        if (existingUser) {
            return res.status(400).json({ message: 'Employee ID already registered' })
        }

        const hashedPassword = await bcrypt.hash(password, 10)

        const newUser = new User({
            employeeId,
            username,
            password: hashedPassword,
            role: 'user'
        })

        await newUser.save()

        const token = jwt.sign(
            { 
                id: newUser._id,
                employeeId: newUser.employeeId,
                username: newUser.username,
                role: newUser.role 
            },
            JWT_SECRET,
            { expiresIn: '24h' }
        )

        res.status(201).json({ 
            message: 'User created successfully',
            token: token,
            user: {
                employeeId: newUser.employeeId,
                username: newUser.username,
                role: newUser.role
            }
        })

    } catch (error) {
        console.error('Signup Error:', error)
        res.status(500).json({ message: 'Server error' })
    }
})


app.post('/api/login', async (req, res) => {
    try {
        const { employeeId, password } = req.body

        if (!employeeId || !password) {
            return res.status(400).json({ message: 'Employee ID and password are required' })
        }

        const user = await User.findOne({ employeeId })
        if (!user) {
            return res.status(400).json({ message: 'Invalid employee ID or password' })
        }

        const isPasswordValid = await bcrypt.compare(password, user.password)
        if (!isPasswordValid) {
            return res.status(400).json({ message: 'Invalid employee ID or password' })
        }

        const token = jwt.sign(
            { 
                id: user._id,
                employeeId: user.employeeId,
                username: user.username,
                role: user.role 
            },
            JWT_SECRET,
            { expiresIn: '24h' }
        )

        res.status(200).json({ 
            message: 'Login successful',
            token: token,
            user: {
                employeeId: user.employeeId,
                username: user.username,
                role: user.role
            }
        })

    } catch (error) {
        console.error('Login Error:', error)
        res.status(500).json({ message: 'Server error' })
    }
})


app.get('/api/profile', verifyToken, async (req, res) => {
    try {
        const user = await User.findById(req.userId).select('-password')
        res.status(200).json({ user })
    } catch (error) {
        res.status(500).json({ message: 'Server error' })
    }
})


app.post('/api/admin/create', verifyToken, verifyAdmin, async (req, res) => {
    try {
        const { employeeId, username, password } = req.body

        if (!employeeId || !username || !password) {
            return res.status(400).json({ message: 'All fields are required' })
        }

        const existingUser = await User.findOne({ employeeId })
        if (existingUser) {
            return res.status(400).json({ message: 'Employee ID already exists' })
        }

        const hashedPassword = await bcrypt.hash(password, 10)

        const newAdmin = new User({
            employeeId,
            username,
            password: hashedPassword,
            role: 'admin'
        })

        await newAdmin.save()

        res.status(201).json({ 
            message: 'Admin created successfully',
            admin: {
                employeeId: newAdmin.employeeId,
                username: newAdmin.username,
                role: newAdmin.role
            }
        })

    } catch (error) {
        console.error('Create Admin Error:', error)
        res.status(500).json({ message: 'Server error' })
    }
})


app.post('/api/announcements', verifyToken, verifyAdmin, async (req, res) => {
    try {
        const { title, content, expiryDate } = req.body

        if (!title || !content || !expiryDate) {
            return res.status(400).json({ message: 'All fields are required' })
        }

        const newAnnouncement = new Announcement({
            title,
            content,
            postedBy: req.userId,
            expiryDate: new Date(expiryDate)
        })

        await newAnnouncement.save()

        res.status(201).json({ 
            message: 'Announcement created successfully',
            announcement: newAnnouncement
        })

    } catch (error) {
        console.error('Create Announcement Error:', error)
        res.status(500).json({ message: 'Server error' })
    }
})


app.get('/api/announcements', verifyToken, async (req, res) => {
    try {
        const currentDate = new Date()
        const announcements = await Announcement.find({
            expiryDate: { $gte: currentDate }
        })
        .populate('postedBy', 'username employeeId')
        .sort({ postDate: -1 })

        res.status(200).json({ announcements })

    } catch (error) {
        console.error('Get Announcements Error:', error)
        res.status(500).json({ message: 'Server error' })
    }
})


app.get('/api/announcements/all', verifyToken, verifyAdmin, async (req, res) => {
    try {
        const announcements = await Announcement.find()
        .populate('postedBy', 'username employeeId')
        .sort({ postDate: -1 })

        res.status(200).json({ announcements })

    } catch (error) {
        console.error('Get All Announcements Error:', error)
        res.status(500).json({ message: 'Server error' })
    }
})


app.put('/api/announcements/:id', verifyToken, verifyAdmin, async (req, res) => {
    try {
        const { title, content, expiryDate } = req.body
        const { id } = req.params

        const updatedAnnouncement = await Announcement.findByIdAndUpdate(
            id,
            { title, content, expiryDate: new Date(expiryDate) },
            { new: true }
        )

        if (!updatedAnnouncement) {
            return res.status(404).json({ message: 'Announcement not found' })
        }

        res.status(200).json({ 
            message: 'Announcement updated successfully',
            announcement: updatedAnnouncement
        })

    } catch (error) {
        console.error('Update Announcement Error:', error)
        res.status(500).json({ message: 'Server error' })
    }
})


app.delete('/api/announcements/:id', verifyToken, verifyAdmin, async (req, res) => {
    try {
        const { id } = req.params

        const deletedAnnouncement = await Announcement.findByIdAndDelete(id)

        if (!deletedAnnouncement) {
            return res.status(404).json({ message: 'Announcement not found' })
        }

        res.status(200).json({ message: 'Announcement deleted successfully' })

    } catch (error) {
        console.error('Delete Announcement Error:', error)
        res.status(500).json({ message: 'Server error' })
    }
})



const PORT = 3000
app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`)
})