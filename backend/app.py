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
app.config['MAIL_USERNAME'] = 'misrasharika486@gmail.com'  # replace with your email
app.config['MAIL_PASSWORD'] = 'hozuosraultqdzpm'  # replace with your app password
mail = Mail(app)

# MongoDB setup
client = MongoClient("mongodb://localhost:27017/")
db = client.PenCrypt
users = db.users
notes = db.notes

# ------------------- SIGNUP -------------------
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

    # Generate OTP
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

# ------------------- LOGIN -------------------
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
    users.update_one({"username": username}, {"$set": {"otp": otp, "otp_expiry": otp_expiry}})

    # Send OTP via email
    msg = Message(subject="Your PenCrypt OTP",
                  sender=app.config['MAIL_USERNAME'],
                  recipients=[user['email']],
                  body=f"Hello {username},\n\nYour OTP is {otp}. It will expire in 5 minutes.\n\n- PenCrypt Team")
    mail.send(msg)

    return jsonify({"message": "OTP sent to your email, verify to login"}), 200

# ------------------- VERIFY OTP -------------------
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

# ------------------- ADD NOTE -------------------
@app.route("/note", methods=["POST"])
def add_note():
    data = request.get_json()
    username = data.get("username")
    content = data.get("content")
    if not users.find_one({"username": username}):
        return jsonify({"error": "User not found"}), 404

    note = {"username": username, "content": content, "shared_with": []}
    result = notes.insert_one(note)
    return jsonify({"message": "Note added", "id": str(result.inserted_id)}), 201

# ------------------- GET NOTES -------------------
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

# ------------------- GET SHARED NOTES -------------------
@app.route("/shared-notes/<username>", methods=["POST"])
def get_shared_notes(username):
    data = request.get_json()
    password = data.get("password")
    user = users.find_one({"username": username})
    if not user or not bcrypt.checkpw(password.encode("utf-8"), user["password"]):
        return jsonify({"error": "Unauthorized"}), 401

    shared = list(notes.find({"shared_with.username": username}))
    for n in shared:
        n["_id"] = str(n["_id"])
        shared_entry = next((s for s in n["shared_with"] if s["username"] == username), None)
        n["permission"] = shared_entry["permission"] if shared_entry else "read"
    return jsonify(shared), 200

# ------------------- GET SINGLE NOTE -------------------
@app.route("/note/<note_id>", methods=["GET"])
def get_note(note_id):
    username = request.args.get("username")
    note = notes.find_one({"_id": ObjectId(note_id)})
    if not note:
        return jsonify({"error": "Note not found"}), 404

    permission = "read"
    if note["username"] == username:
        permission = "edit"
    else:
        shared_entry = next((s for s in note.get("shared_with", []) if s["username"] == username), None)
        if shared_entry:
            permission = shared_entry["permission"]
        else:
            return jsonify({"error": "Unauthorized"}), 401

    return jsonify({
        "_id": str(note["_id"]),
        "content": note["content"],
        "permission": permission,
        "shared_with": note.get("shared_with", [])
    })

# ------------------- UPDATE NOTE -------------------
@app.route("/note/<note_id>", methods=["PUT"])
def update_note(note_id):
    data = request.get_json()
    username = data.get("username")
    content = data.get("content")
    note = notes.find_one({"_id": ObjectId(note_id)})
    if not note:
        return jsonify({"error": "Note not found"}), 404

    if note["username"] != username:
        shared_entry = next((s for s in note.get("shared_with", []) if s["username"] == username), None)
        if not shared_entry or shared_entry["permission"] != "edit":
            return jsonify({"error": "No edit permission"}), 403

    notes.update_one({"_id": ObjectId(note_id)}, {"$set": {"content": content}})
    return jsonify({"message": "Note updated"}), 200

# ------------------- DELETE NOTE -------------------
@app.route("/note/<note_id>", methods=["DELETE"])
def delete_note(note_id):
    result = notes.delete_one({"_id": ObjectId(note_id)})
    if result.deleted_count == 0:
        return jsonify({"error": "Note not found"}), 404
    return jsonify({"message": "Note deleted"}), 200

# ------------------- SHARE NOTE -------------------
@app.route("/share-note", methods=["POST"])
def share_note():
    data = request.get_json()
    note_id = data.get("note_id")
    from_user = data.get("from_user")
    to_user = data.get("to_user")
    permission = data.get("permission", "read")

    sender = users.find_one({"username": from_user})
    recipient = users.find_one({"username": to_user})
    if not sender or not recipient:
        return jsonify({"error": "Invalid sender or recipient"}), 404

    note = notes.find_one({"_id": ObjectId(note_id), "username": from_user})
    if not note:
        return jsonify({"error": "Note not found"}), 404

    # Check if already shared
    updated = False
    for s in note.get("shared_with", []):
        if s["username"] == to_user:
            s["permission"] = permission
            updated = True
            break
    if not updated:
        note.setdefault("shared_with", []).append({"username": to_user, "permission": permission})

    notes.update_one({"_id": ObjectId(note_id)}, {"$set": {"shared_with": note["shared_with"]}})
    return jsonify({"message": f"Note shared with {to_user} ({permission}) successfully"}), 200

# ------------------- REVOKE ACCESS -------------------
@app.route("/revoke-access", methods=["POST"])
def revoke_access():
    data = request.get_json()
    note_id = data.get("note_id")
    owner = data.get("owner")
    revoke_user = data.get("revoke_user")

    note = notes.find_one({"_id": ObjectId(note_id)})
    if not note or note["username"] != owner:
        return jsonify({"error": "Access denied"}), 403

    notes.update_one({"_id": ObjectId(note_id)},
                     {"$pull": {"shared_with": {"username": revoke_user}}})
    return jsonify({"message": f"Access revoked for {revoke_user}"}), 200

# ------------------- GET ALL USERS -------------------
@app.route("/users", methods=["GET"])
def get_users():
    all_users = list(users.find({}, {"_id": 0, "username": 1}))
    return jsonify(all_users), 200
# ------------------- DELETE USER (and their notes) -------------------
@app.route("/delete-user/<username>", methods=["DELETE"])
def delete_user(username):
    user = users.find_one({"username": username})
    if not user:
        return jsonify({"error": "User not found"}), 404

    # Delete all notes of this user
    notes.delete_many({"username": username})

    # Delete the user
    users.delete_one({"username": username})

    return jsonify({"message": f"User '{username}' and all their notes have been deleted"}), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
