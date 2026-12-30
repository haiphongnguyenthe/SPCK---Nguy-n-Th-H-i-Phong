const STORAGE_KEY = "users";
const CURRENT_USER_KEY = "currentUser";

const registerForm = document.getElementById("registerForm");
const loginForm = document.getElementById("loginForm");

function getUsers() {
  return JSON.parse(localStorage.getItem(STORAGE_KEY)) || [];
}

function validateEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function toHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

function fromHex(hex) {
  const bytes = new Uint8Array(hex.length / 2);

  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  }

  return bytes;
}

async function hashPassword(password, salt = null) {
  if (!salt) {
    const saltArray = crypto.getRandomValues(new Uint8Array(16));

    salt = toHex(saltArray);
  }

  const encoder = new TextEncoder();

  const passwordKey = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );

  const hashBuffer = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: fromHex(salt),
      iterations: 600000,
      hash: "SHA-256",
    },
    passwordKey,
    256,
  );

  return {
    salt: salt,
    passwordHash: toHex(hashBuffer),
  };
}

async function verifyPassword(password, user) {
  const result = await hashPassword(password, user.salt);

  return result.passwordHash === user.passwordHash;
}

if (registerForm) {
  registerForm.addEventListener("submit", async function (event) {
    event.preventDefault();

    const fullname = document.getElementById("fullname").value.trim();
    const email = document.getElementById("email").value.trim().toLowerCase();
    const username = document.getElementById("username").value.trim();
    const password = document.getElementById("password").value;
    const confirmPassword = document.getElementById("confirmPassword").value;

    if (!fullname || !email || !username || !password || !confirmPassword) {
      alert("Vui lòng nhập đầy đủ thông tin!");
      return;
    }

    if (!validateEmail(email)) {
      alert("Email không hợp lệ!");
      return;
    }

    if (password.length < 6) {
      alert("Mật khẩu phải có ít nhất 6 ký tự!");
      return;
    }

    if (password !== confirmPassword) {
      alert("Mật khẩu xác nhận không khớp!");
      return;
    }

    const users = getUsers();

    const existingUser = users.find(
      (user) =>
        user.email.toLowerCase() === email ||
        user.username.toLowerCase() === username.toLowerCase(),
    );

    if (existingUser) {
      alert("Email hoặc tên đăng nhập đã được sử dụng!");
      return;
    }

    try {
      const passwordData = await hashPassword(password);

      const newUser = {
        fullname: fullname,
        email: email,
        username: username,
        salt: passwordData.salt,
        passwordHash: passwordData.passwordHash,
        createdAt: new Date().toISOString(),
      };

      users.push(newUser);

      localStorage.setItem(STORAGE_KEY, JSON.stringify(users));

      alert("Đăng ký thành công!");

      registerForm.reset();

      window.location.href = "login.html";
    } catch (error) {
      console.error(error);
      alert("Không thể xử lý mật khẩu. Hãy kiểm tra trình duyệt!");
    }
  });
}
if (loginForm) {
  loginForm.addEventListener("submit", async function (event) {
    event.preventDefault();

    const email = document.getElementById("email").value.trim().toLowerCase();
    const password = document.getElementById("password").value;

    if (!email || !password) {
      alert("Vui lòng nhập email và mật khẩu!");
      return;
    }

    const users = getUsers();
    const currentUser = users.find(
      (user) => user.email.toLowerCase() === email,
    );

    if (!currentUser) {
      alert("Email hoặc mật khẩu không chính xác!");
      return;
    }

    try {
      const isPasswordCorrect = await verifyPassword(password, currentUser);

      if (!isPasswordCorrect) {
        alert("Email hoặc mật khẩu không chính xác!");
        return;
      }
      const userSession = {
        fullname: currentUser.fullname,
        email: currentUser.email,
        username: currentUser.username,
      };

      localStorage.setItem(CURRENT_USER_KEY, JSON.stringify(userSession));

      alert("Đăng nhập thành công!");

      loginForm.reset();

      window.location.href = "index.html";
    } catch (error) {
      console.error(error);
      alert("Đã xảy ra lỗi khi xác minh mật khẩu!");
    }
  });
}