# Secure Certificate Vault

A full-stack web application for secure certificate management with AES-256 encryption.

## Features

- ✅ User authentication with bcryptjs password hashing
- ✅ AES-256-GCM encryption for certificate storage
- ✅ Master security key for vault unlock
- ✅ Secure session management with HTTP-only cookies
- ✅ Modern glassmorphic UI design
- ✅ RESTful API with authentication middleware

## Tech Stack

- **Backend:** Node.js, Express.js
- **Frontend:** HTML5, CSS3, Vanilla JavaScript
- **Database:** LowDB (JSON)
- **Security:** bcryptjs, crypto (Node.js)

## Installation

```bash
npm install
```

## Running Locally

```bash
npm start
```

The app will run on `http://localhost:3000`

## Usage

1. **Register** - Create an account with username, password, and master security key
2. **Login** - Access your secure dashboard
3. **Unlock Vault** - Enter your master security key to decrypt data
4. **Store Certificate** - Add and encrypt certificate information
5. **Logout** - Secure exit

## API Endpoints

- `POST /api/register` - User registration
- `POST /api/login` - User login
- `POST /api/certificate/unlock` - Unlock vault with security key
- `POST /api/certificate/save` - Save encrypted certificate
- `GET /api/logout` - User logout

## Security

- Passwords hashed with bcryptjs (12 rounds)
- Certificates encrypted with AES-256-GCM
- Session-based authentication
- Protected API endpoints with middleware

## Deployment

Ready to deploy on Render.com, Railway.app, or similar platforms.

## License

MIT
