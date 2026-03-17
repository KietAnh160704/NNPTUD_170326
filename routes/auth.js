var express = require("express");
var router = express.Router();
let userController = require('../controllers/users');
let { RegisterValidator, validationResult } = require('../utils/validatorHandler');
let { CheckLogin } = require('../utils/authHandler');

const fs = require('fs');
const jwt = require('jsonwebtoken');
const path = require('path');

// Đọc khóa bí mật để ký Token
const privateKey = fs.readFileSync(path.join(__dirname, '../private.key'), 'utf8');

// --- REGISTER ---
router.post('/register', RegisterValidator, validationResult, async function (req, res, next) {
    try {
        let newItem = await userController.CreateAnUser(
            req.body.username, req.body.password, req.body.email,
            "69af870aaa71c433fa8dda8e"
        );
        res.send(newItem);
    } catch (err) {
        res.status(400).send({ message: err.message });
    }
});

// --- LOGIN (RS256) ---
router.post('/login', async function (req, res, next) {
    try {
        let { username, password } = req.body;
        let result = await userController.FindUserByUsername(username);
        
        if (!result) return res.status(403).send("sai thong tin dang nhap");
        if (result.lockTime > Date.now()) return res.status(404).send("ban dang bi ban");

        result = await userController.CompareLogin(result, password);
        if (!result) return res.status(403).send("sai thong tin dang nhap");

        // Ký token RS256
        const token = jwt.sign(
            { _id: result._id, username: result.username }, 
            privateKey, 
            { algorithm: 'RS256', expiresIn: '24h' }
        );

        res.cookie("LOGIN_NNPTUD_S3", token, {
            maxAge: 24 * 60 * 60 * 1000,
            httpOnly: true
        });

        res.status(200).send({
            message: "Login thành công",
            token: token // Dùng cái này dán vào Authorization Postman
        });

    } catch (err) {
        res.status(400).send({ message: err.message });
    }
});

// --- GET ME ---
router.get('/me', CheckLogin, function (req, res, next) {
    res.send(req.user);
});

// --- CHANGE PASSWORD ---
router.post('/change-password', CheckLogin, async function (req, res, next) {
    try {
        const { oldPassword, newPassword } = req.body;
        const userId = req.user._id;

        if (!newPassword || newPassword.length < 6) {
            return res.status(400).send("Mật khẩu mới phải có ít nhất 6 ký tự");
        }

        let result = await userController.ChangePassword(userId, oldPassword, newPassword);
        if (!result.success) return res.status(400).send(result.message);

        res.send("Đổi mật khẩu thành công");
    } catch (err) {
        res.status(400).send({ message: err.message });
    }
});

module.exports = router;