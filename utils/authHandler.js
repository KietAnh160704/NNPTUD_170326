const userController = require('../controllers/users');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');

// Đọc khóa công khai (Public Key) - File này dùng để Verify token RS256
const publicKey = fs.readFileSync(path.join(__dirname, '../public.key'), 'utf8');

module.exports = {
    CheckLogin: async function (req, res, next) {
        let token = req.headers.authorization;

        // 1. Kiểm tra Token trong Header hoặc Cookie
        if (!token) {
            if (req.cookies.LOGIN_NNPTUD_S3) {
                token = req.cookies.LOGIN_NNPTUD_S3;
            } else {
                return res.status(401).send("ban chua dang nhap");
            }
        }

        // Nếu token lấy từ header Authorization (thường có chữ 'Bearer ')
        if (token.startsWith('Bearer ')) {
            token = token.slice(7, token.length);
        }

        try {
            // 2. GIẢI MÃ TOKEN BẰNG PUBLIC KEY
            const decoded = jwt.verify(token, publicKey, { algorithms: ['RS256'] });

            // 3. Lấy thông tin User từ ID đã giải mã trong token
            let user = await userController.GetUserById(decoded.id || decoded._id);
            
            if (!user) {
                return res.status(401).send("nguoi dung khong ton tai");
            }

            // Gán thông tin user vào request
            req.user = user;
            next();
        } catch (error) {
            // Nếu token hết hạn hoặc sai thuật toán sẽ nhảy vào đây
            return res.status(401).send("Token khong hop le hoac da het han");
        }
    }
}