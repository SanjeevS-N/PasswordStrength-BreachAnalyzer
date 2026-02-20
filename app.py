from flask import Flask, render_template, request
from engine import analyze_password
from database import init_db, save_to_db
import sqlite3
from flask import jsonify

app = Flask(__name__)

# Initialize database when app starts
init_db()

@app.route("/", methods=["GET", "POST"])
def home():
    result = None

    if request.method == "POST":
        password = request.form["password"]
        result = analyze_password(password)

        # Save result to database
        save_to_db(result)

    return render_template("index.html", result=result)


if __name__ == "__main__":
    app.run()



@app.route("/admin/logs")
def view_logs():
    conn = sqlite3.connect("password_data.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM password_logs")
    rows = cursor.fetchall()
    conn.close()
    return jsonify(rows)
