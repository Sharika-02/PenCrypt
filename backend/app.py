from flask import Flask, request, jsonify
from flask_cors import CORS
from pymongo import MongoClient
from bson.objectid import ObjectId
import bcrypt
from flask_mail import Mail, Message
import random
import datetime

app = Flask(__name__)
CORS(app)

# Mail configuration
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'misrasharika486@gmail.com'       # replace with your email
app.config['MAIL_PASSWORD'] = 'hozuosraultqdzpm'   # replace with your app password
mail = Mail(app)

# MongoDB setup
client = MongoClient("mongodb://localhost:27017/")
db = client.PenCrypt
users = db.users
notes = db.notes


@app.route("/signup", methods=["POST"])
def signup():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")
    email = data.get("email")

    if not username or not password or not email:
        return jsonify({"error": "Username, password, and email required"}), 400

    if users.find_one({"username": username}):
        return jsonify({"error": "User already exists"}), 400

    hashed_password = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

    users.insert_one({
        "username": username,
        "password": hashed_password,
        "email": email,
        "otp": None,
        "otp_expiry": None
    })

    # Generate OTP for signup
    otp = str(random.randint(100000, 999999))
    otp_expiry = datetime.datetime.utcnow() + datetime.timedelta(minutes=5)
    users.update_one({"username": username}, {"$set": {"otp": otp, "otp_expiry": otp_expiry}})

    # Send OTP via email
    msg = Message(subject="Your PenCrypt OTP",
                  sender=app.config['MAIL_USERNAME'],
                  recipients=[email],
                  body=f"Hello {username},\n\nYour OTP is {otp}. It will expire in 5 minutes.\n\n- PenCrypt Team")
    mail.send(msg)

    return jsonify({"message": "Signup successful. OTP sent to your email"}), 201


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")

    user = users.find_one({"username": username})
    if not user:
        return jsonify({"error": "Invalid username or password"}), 401

    if not bcrypt.checkpw(password.encode("utf-8"), user["password"]):
        return jsonify({"error": "Invalid username or password"}), 401

    # Generate OTP
    otp = str(random.randint(100000, 999999))
    otp_expiry = datetime.datetime.utcnow() + datetime.timedelta(minutes=5)
    users.update_one({"username": username},
                     {"$set": {"otp": otp, "otp_expiry": otp_expiry}})

    # Send OTP via email
    msg = Message(subject="Your PenCrypt OTP",
                  sender=app.config['MAIL_USERNAME'],
                  recipients=[user['email']],
                  body=f"Hello {username},\n\nYour OTP is {otp}. It will expire in 5 minutes.\n\n- PenCrypt Team")
    mail.send(msg)

    return jsonify({"message": "OTP sent to your email, verify to login"}), 200


@app.route("/verify-otp", methods=["POST"])
def verify_otp():
    data = request.get_json()
    username = data.get("username")
    otp_input = data.get("otp")

    user = users.find_one({"username": username})
    if not user:
        return jsonify({"error": "Invalid username"}), 401

    if user.get("otp") != otp_input:
        return jsonify({"error": "Invalid OTP"}), 401

    if datetime.datetime.utcnow() > user.get("otp_expiry"):
        return jsonify({"error": "OTP expired"}), 401

    # Clear OTP after verification
    users.update_one({"username": username}, {"$set": {"otp": None, "otp_expiry": None}})

    return jsonify({"message": "Login successful"}), 200


@app.route("/note", methods=["POST"])
def add_note():
    data = request.get_json()
    username = data.get("username")
    content = data.get("content")

    if not users.find_one({"username": username}):
        return jsonify({"error": "User not found"}), 404

    note = {"username": username, "content": content}
    result = notes.insert_one(note)
    return jsonify({"message": "Note added", "id": str(result.inserted_id)}), 201


@app.route("/notes/<username>", methods=["POST"])
def get_notes(username):
    data = request.get_json()
    password = data.get("password")

    user = users.find_one({"username": username})
    if not user or not bcrypt.checkpw(password.encode("utf-8"), user["password"]):
        return jsonify({"error": "Unauthorized"}), 401

    user_notes = list(notes.find({"username": username}))
    for n in user_notes:
        n["_id"] = str(n["_id"])

    return jsonify(user_notes), 200


@app.route("/note/<note_id>", methods=["PUT"])
def update_note(note_id):
    data = request.get_json()
    username = data.get("username")
    content = data.get("content")

    note = notes.find_one({"_id": ObjectId(note_id), "username": username})
    if not note:
        return jsonify({"error": "Note not found"}), 404

    notes.update_one({"_id": ObjectId(note_id)}, {"$set": {"content": content}})
    return jsonify({"message": "Note updated"}), 200


@app.route("/note/<note_id>", methods=["DELETE"])
def delete_note(note_id):
    result = notes.delete_one({"_id": ObjectId(note_id)})
    if result.deleted_count == 0:
        return jsonify({"error": "Note not found"}), 404
    return jsonify({"message": "Note deleted"}), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
