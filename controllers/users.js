let userModel = require("../schemas/users");
let bcrypt = require('bcrypt');

module.exports = {
    CreateAnUser: async function (username, password, email, role,
        fullName, avatarUrl, status, loginCount
    ) {
        let newUser = new userModel({
            username: username,
            password: password,
            email: email,
            fullName: fullName,
            avatarUrl: avatarUrl,
            status: status,
            role: role,
            loginCount: loginCount
        })
        await newUser.save();
        return newUser;
    },
    FindUserByUsername: async function (username) {
        return await userModel.findOne({
            isDeleted: false,
            username: username
        })
    },
    CompareLogin: async function (user, password) {
        if (bcrypt.compareSync(password, user.password)) {
            user.loginCount = 0;
            await user.save()
            return user;
        }
        user.loginCount++;
        if (user.loginCount == 3) {
            user.lockTime = new Date(Date.now() + 24 * 60 * 60 * 1000);
            user.loginCount = 0;
        }
        await user.save()
        return false;
    },
    GetUserById: async function (id) {
        try {
            let user = await userModel.findOne({
                _id: id,
                isDeleted: false
            })
            return user;
        } catch (error) {
            return false;
        }
    },

    ChangePassword: async function (userId, oldPassword, newPassword) {
        try {
            // 1. Tìm user
            let user = await userModel.findById(userId);
            if (!user) return { success: false, message: "Người dùng không tồn tại" };

            // 2. Kiểm tra mật khẩu cũ (giống logic CompareLogin của bạn)
            const isMatch = bcrypt.compareSync(oldPassword, user.password);
            if (!isMatch) return { success: false, message: "Mật khẩu cũ không chính xác" };

            // 3. Validate mật khẩu mới (Ví dụ: ít nhất 6 ký tự)
            if (newPassword.length < 6) {
                return { success: false, message: "Mật khẩu mới phải có ít nhất 6 ký tự" };
            }

            // 4. Hash mật khẩu mới và lưu
            const salt = bcrypt.genSaltSync(10);
            user.password = bcrypt.hashSync(newPassword, salt);
            await user.save();

            return { success: true, message: "Đổi mật khẩu thành công" };
        } catch (error) {
            return { success: false, message: error.message };
        }
    }
}