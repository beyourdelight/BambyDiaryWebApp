//Import เครื่องมือ 
const express = require('express');
const path = require('path');
const session = require('express-session');
const mysql = require('mysql');
const nodemailer = require('nodemailer'); 
const bcrypt = require('bcryptjs');

// เชื่อมต่อ DB 
const connection = mysql.createConnection({
    host: 'localhost',
    user: "root",
    password: "", // รหัสผ่าน XAMPP ของคุณ (ปกติคือว่างๆ)
    database: "bamby_diary_db" // <-- 1. อัปเดตชื่อ DB ของคุณ
});

// ตั้งค่า Express 
const app = express();

app.set("views", path.join(__dirname, "views")); // บอกว่าไฟล์ EJS อยู่ในโฟลเดอร์ /views
app.set('view engine', 'ejs'); // บอกว่าจะใช้ EJS เป็น Template

app.use(express.static(path.join(__dirname, 'public')));
app.use(session({
    secret: "my-bamby-diary-secret-key", 
    resave: true,
    saveUninitialized: true
}));


// ทำให้ Express อ่านข้อมูลจาก <form> ที่ส่งมาแบบ POST ได้
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// Middleware 
// ล็อกหน้าที่ไม่ต้องการให้คนทั่วไปเข้า
function checkAuth(req, res, next) {
    if (req.session.loggedin) {
        // ถ้าล็อกอินแล้ว (มี session) ให้ผ่านไป
        next();
    } else {
        // ถ้ายังไม่ล็อกอิน ให้เด้งไปหน้า /login
        res.redirect('/login?message=Please login first');
    }
}

//  Routes

//  Routes ที่คนทั่วไปเข้าได้ 

// Home
app.get("/", function(req, res) {
    // ส่ง 'session' ไปให้ home.ejs รู้ว่าล็อกอินหรือยัง
    // (ใช้ || {} เพื่อป้องกัน lỗi ถ้า session ว่าง)
    res.render("home", { 
        session: req.session || {} ,
        currentPage: 'home'
    });
});


// Login
app.get("/login", function(req, res) {
    // รับ message จาก query string (ถ้ามี)
    const message = req.query.message || ''; 
    res.render("login", { 
        message: message,
        currentPage: 'login'
    });
});


//  Register 
app.get("/register", function(req, res) {
    res.render("register", { 
        message: '', 
        currentPage: 'register'
    });
});

// Forgot Password
app.get("/forgot", function(req, res) {
    res.render("forgot", { 
        message: '', vhf1: 'visible', vhf2: 'hidden', user_name: '', 
        currentPage: 'forgot'
    });
});

//  Routes ประมวลผล

// รับค่า Register 
app.post("/register", function(req, res) {
    const { email, fullname, password, dob, phone, address } = req.body;

    // เช็กอีเมลซ้ำ 
    connection.query('SELECT email FROM Member WHERE email = ?', [email], (err, results) => {
        if (err) throw err;
        if (results.length > 0) {
            res.render("register", { message: 'This email is already in use.' });
        } else {
            // เข้ารหัส (bcrypt+salt)
            bcrypt.hash(password, 10, (err, hash) => {
                if (err) throw err;
                connection.query(
                    'INSERT INTO Member (email, fullname, password, dob, phone, address) VALUES (?, ?, ?, ?, ?, ?)',
                    [email, fullname, hash, dob, phone, address],
                    (err, results) => {
                        if (err) throw err;
                        console.log("Registered new member!");
                        res.redirect("/login");
                    }
                );
            });
        }
    });
});

// รับค่า Login 
app.post("/login", function(req, res) {
    const email = req.body.username; // ฟอร์ม login จะส่ง email มาในชื่อ 'username'
    const password = req.body.password;

    connection.query('SELECT * FROM Member WHERE email = ?', [email], (err, results) => {
        if (err) throw err;
        if (results.length > 0) {
            // เจออีเมล -> เทียบรหัส
            bcrypt.compare(password, results[0].password, (err, isMatch) => {
                if (err) throw err;
                if (isMatch) {
                    // รหัสถูก
                    req.session.loggedin = true;
                    req.session.email = results[0].email;
                    req.session.fullname = results[0].fullname; // เก็บชื่อไว้ทักทาย
                    res.redirect('/'); // กลับไปหน้า Home
                } else {
                    res.render("login", { message: 'Incorrect password' });
                }
            });
        } else {
            // ไม่เจออีเมล 
            res.render("login", { message: 'Email not found' });
        }
    });
});

// ลืมรหัส 
app.post("/forgot", (req, res) => {
    const email = req.body.username; // รับอีเมลที่กรอกมา

    connection.query('SELECT * FROM Member WHERE email = ?', [email], (err, rowM) => {
        if (err) throw err;
        if (rowM.length > 0) {
            let randomPass = Math.random().toString(36).substring(2, 10);
            let subject = "Bamby's Diary - Your Temporary Password";
            let html = `Hello ${rowM[0].fullname},<br>Your temporary password is: <b>${randomPass}</b><br>Please use this password to log in`;
            
            sendmail(email, subject, html); 

            // อัปเดตรหัสใหม่ 
            bcrypt.hash(randomPass, 10, (err, hash) => {
                if (err) throw err;
                connection.query("UPDATE Member SET password = ? WHERE email = ?", [hash, email], (err) => {
                    if (err) throw err;
                    res.render("forgot", { message: 'A new password has been sent to your email.', vhf1: 'hidden', vhf2: 'visible', user_name: email });
                });
            });
        } else {
            res.render("forgot", { message: 'Email not found', vhf1: 'visible', vhf2: 'hidden', user_name: email });
        }
    });
});

// Logout 
app.get("/logout", (req, res) => {
    req.session.destroy((err) => {
        res.redirect('/');
    });
});

// Routes ที่ต้องล็อกอิน 
//  checkAuth คั่น

// เขียนจดหมายถึงบี้
app.get("/letter", checkAuth, function(req, res) {
    // ถ้ามาถึงนี่ได้ แสดงว่าล็อกอินแล้ว
    res.render("letter", { 
        session: req.session, 
        currentPage: 'letter' 
    });
});

// รับจดมายจากฟอร์ม
app.post("/letter", checkAuth, function(req, res) {
    const message = req.body.bambyMessage;
    const email = req.session.email; // เอา email ของคนที่ล็อกอินอยู่

    connection.query(
        "INSERT INTO Letters (member_email, message) VALUES (?, ?)",
        [email, message],
        (err, results) => {
            if (err) throw err;
            console.log("Letter saved!");
            res.redirect('/messages'); // ส่งเสร็จ ไปหน้าจดหมาย
        }
    );
});

// กระทู้จดหมายบี้
app.get("/messages", checkAuth, function(req, res) {
    // ดึงข้อมูลจดหมาย + JOIN ตาราง Member เพื่อเอา "ชื่อ"
    const sql = `SELECT L.message, L.sent_at, M.fullname 
                FROM Letters L
                JOIN Member M ON L.member_email = M.email
                ORDER BY L.sent_at DESC`;
    
    connection.query(sql, (err, results) => {
        if (err) throw err;
        // 2. อัปเดตชื่อไฟล์ EJS ที่จะ Render
        res.render("messageBoard", { 
            session: req.session, 
            messages: results, 
            currentPage: 'blog' // <-- 6. เพิ่มอันนี้ (สำคัญ)
        });
    });
});

// ส่งเมล
function sendmail(toemail, subject, html) {
    const transporter = nodemailer.createTransport({
        host: 'smtp.gmail.com',
        service: 'gmail',  
        auth: {
            
            user: 'chutikarn.ruangp@gmail.com',   

            
            pass: 'pybh jrwl arvn dioe'    
        }
    });
    
    let mailOptions = {
        // อีเมลผู้ส่ง
        from: '"Bamby Diary" <chutikarn.ruangp@gmail.com>',  
        to: toemail,
        subject: subject,
        html: html
    };

    transporter.sendMail(mailOptions, (error, info) => {
        if (error) {
            console.log("--- ERROR Sending Email ---");
            console.log(error); // ไว้ดู Error
        }
        else {
            console.log("Send email successful"); // ถ้าสำเร็จขึ้นอันนี้
        }
    });
}


app.listen(7003, () => {
    console.log("Server is running at http://localhost:7003");
});