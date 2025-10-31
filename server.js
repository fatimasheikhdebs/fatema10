import express from "express";
import mysql from "mysql2";
import cors from "cors";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

const app = express();
app.use(express.json());
app.use(cors());

const PORT = 3000;
const SECRET_KEY = "secretkey123";

// 🔹 إنشاء الاتصال بقاعدة البيانات
const db = mysql.createConnection({
  host: "localhost",
  user: "root",
  password: "", // إذا عندك كلمة مرور لـ MySQL اكتبيها هون
  database: "fatima10"
});

// 🔹 التأكد من الاتصال
db.connect(err => {
  if (err) {
    console.log("❌ خطأ في الاتصال بقاعدة البيانات:", err);
  } else {
    console.log("✅ تم الاتصال بقاعدة البيانات بنجاح!");
  }
});

// 🧾 تسجيل مستخدم جديد
app.post("/signup", async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password)
    return res
      .status(400)
      .json({ message: "الرجاء إدخال اسم المستخدم وكلمة المرور" });

  // تحقق إذا المستخدم موجود مسبقًا
  db.query(
    "SELECT * FROM users WHERE username = ?",
    [username],
    async (err, results) => {
      if (err) return res.status(500).json({ message: "خطأ في السيرفر" });

      if (results.length > 0) {
        return res.status(400).json({ message: "المستخدم موجود بالفعل" });
      }

      // تشفير كلمة المرور
      const hashedPassword = await bcrypt.hash(password, 10);

      // إدخال المستخدم في قاعدة البيانات
      db.query(
        "INSERT INTO users (username, password) VALUES (?, ?)",
        [username, hashedPassword],
        err => {
          if (err) return res.status(500).json({ message: "خطأ أثناء الحفظ" });
          res.json({ message: "✅ تم إنشاء الحساب بنجاح" });
        }
      );
    }
  );
});

// 🔐 تسجيل الدخول
app.post("/login", (req, res) => {
  const { username, password } = req.body;

  if (!username || !password)
    return res
      .status(400)
      .json({ message: "الرجاء إدخال اسم المستخدم وكلمة المرور" });

  // جلب المستخدم من قاعدة البيانات
  db.query(
    "SELECT * FROM users WHERE username = ?",
    [username],
    async (err, results) => {
      if (err) return res.status(500).json({ message: "خطأ في السيرفر" });
      if (results.length === 0)
        return res
          .status(401)
          .json({ message: "اسم المستخدم أو كلمة المرور غير صحيحة" });

      const user = results[0];
      const isMatch = await bcrypt.compare(password, user.password);

      if (!isMatch)
        return res
          .status(401)
          .json({ message: "اسم المستخدم أو كلمة المرور غير صحيحة" });

      // إنشاء التوكن
      const token = jwt.sign({ username }, SECRET_KEY, { expiresIn: "1h" });
      res.json({ token });
    }
  );
});

// 🛡️ صفحة محمية
app.get("/welcome", (req, res) => {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];
  if (!token) return res.status(401).json({ message: "مطلوب توكن" });

  jwt.verify(token, SECRET_KEY, (err, user) => {
    if (err) return res.status(403).json({ message: "توكن غير صالح" });
    res.json({ message: `👋 مرحبًا ${user.username}` });
  });
});

// 🚀 تشغيل السيرفر
app.listen(PORT, () =>
  console.log(`🚀 السيرفر يعمل على http://localhost:${PORT}`)
);
