from flask import Flask, request, jsonify
from flask_cors import CORS
from pymongo import MongoClient
from bson.objectid import ObjectId

app = Flask(__name__)
CORS(app)

# MongoDB connection
client = MongoClient("mongodb://localhost:27017/")
db = client.PenCrypt
users = db.users
notes = db.notes


# ---------------- USER AUTH ----------------
@app.route("/signup", methods=["POST"])
def signup():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")  # master password

    if users.find_one({"username": username}):
        return jsonify({"error": "User already exists"}), 400

    users.insert_one({"username": username, "password": password})
    return jsonify({"message": "Signup successful"}), 201


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")

    user = users.find_one({"username": username})
    if not user or user["password"] != password:
        return jsonify({"error": "Invalid username or password"}), 401

    return jsonify({"message": "Login successful"})


# ---------------- NOTES ----------------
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


@app.route("/notes/<username>", methods=["POST"])  # POST method for frontend
def get_notes(username):
    data = request.get_json()
    password = data.get("password")

    user = users.find_one({"username": username})
    if not user or user["password"] != password:
        return jsonify({"error": "Unauthorized"}), 401

    user_notes = list(notes.find({"username": username}))
    for n in user_notes:
        n["_id"] = str(n["_id"])  # Convert ObjectId -> string
    return jsonify(user_notes)


@app.route("/note/<note_id>", methods=["PUT"])
def update_note(note_id):
    data = request.get_json()
    username = data.get("username")
    content = data.get("content")

    note = notes.find_one({"_id": ObjectId(note_id), "username": username})
    if not note:
        return jsonify({"error": "Note not found"}), 404

    notes.update_one(
        {"_id": ObjectId(note_id)},
        {"$set": {"content": content}}
    )
    return jsonify({"message": "Note updated"})


@app.route("/note/<note_id>", methods=["DELETE"])
def delete_note(note_id):
    result = notes.delete_one({"_id": ObjectId(note_id)})
    if result.deleted_count == 0:
        return jsonify({"error": "Note not found"}), 404
    return jsonify({"message": "Note deleted"})


# ---------------- MAIN ----------------
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
