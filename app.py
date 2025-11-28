from flask import Flask, request, jsonify, send_file, render_template, session, redirect, url_for, flash, make_response
from pymongo import MongoClient
from bson.objectid import ObjectId
from bson.errors import InvalidId
from PyPDF2 import PdfReader
import hashlib, json, io
import os
import re
import pytesseract
from PIL import Image
from datetime import datetime
from datetime import timedelta
from io import BytesIO
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

# PDF imports
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet

# Digital signature imports
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
import base64

app = Flask(__name__)
app.secret_key = "yoursecretkey"

# MongoDB connection
client = MongoClient("mongodb://localhost:27017/")
db = client["student_report_verification"]
records_collection = db["records"]
admins_col = db["admins"]
verifiers_col = db["verifiers"]
students_col = db["students"]
reports_col = db["reports"]
verification_history_col = db["verification_history"]
private_keys_collection = db["private_keys"]
public_keys_collection = db["public_keys"]

# Digital Signature Functions
def generate_key_pair():
    """Generate RSA key pair for digital signatures"""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    return private_key

def serialize_private_key(private_key):
    """Serialize private key to PEM format for storage"""
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

def serialize_public_key(private_key):
    """Extract and serialize public key to PEM format"""
    public_key = private_key.public_key()
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def deserialize_private_key(pem_data):
    """Load private key from PEM data"""
    return serialization.load_pem_private_key(
        pem_data.encode() if isinstance(pem_data, str) else pem_data,
        password=None,
        backend=default_backend()
    )

def deserialize_public_key(pem_data):
    """Load public key from PEM data"""
    return serialization.load_pem_public_key(
        pem_data.encode() if isinstance(pem_data, str) else pem_data,
        backend=default_backend()
    )

def verify_digital_signature(record):
    """Verify digital signature using public key cryptography"""
    try:
        # Reconstruct the exact data that was signed
        data_to_verify = {
            "name": record["name"],
            "regNumber": record["reg_no"],
            "units": record["units"],
            "timestamp": record["timestamp"]
        }
        
        # Serialize exactly as during signing
        record_str = json.dumps(data_to_verify, sort_keys=True).encode()
        signature = base64.b64decode(record["signature"])
        public_key_pem = record["public_key"]
        
        # Load public key
        public_key = deserialize_public_key(public_key_pem)
        
        # Verify signature
        public_key.verify(
            signature,
            record_str,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        return True, "✅ Digital signature verification successful - Record is authentic and untampered"
        
    except Exception as e:
        return False, f"❌ Digital signature verification failed: {str(e)}"

def verify_digital_signature_report(report):
    """Verify digital signature for report documents"""
    try:
        print(f"\n=== DEBUG VERIFICATION ===")
        print(f"Verifying report for: {report['student_name']}")
        print(f"Report timestamp: {report.get('timestamp', 'MISSING')}")
        print(f"Report units: {report['units']}")
        
        # Reconstruct the EXACT same data structure used during signing
        data_to_verify = {
            "student_name": report["student_name"],
            "reg_no": report["reg_no"], 
            "units": report["units"],
            "timestamp": report.get("timestamp")  # Use .get() for safety
        }
        
        # If timestamp is missing, remove it from verification data
        if data_to_verify["timestamp"] is None:
            del data_to_verify["timestamp"]
            print("Timestamp not found in report, verifying without timestamp")
        else:
            print("Using timestamp for verification")
        
        print(f"Data for verification: {data_to_verify}")
        
        # Serialize EXACTLY as during signing
        record_str = json.dumps(data_to_verify, sort_keys=True, separators=(',', ':')).encode()
        print(f"Serialized data for verification: {record_str}")
        
        signature = base64.b64decode(report["digital_signature"])
        public_key_pem = report["public_key"]
        
        public_key = deserialize_public_key(public_key_pem)
        
        # Verify signature
        public_key.verify(
            signature,
            record_str,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        print("=== DEBUG: Signature verification SUCCESSFUL ===")
        return True, "✅ Digital signature verification successful - Document is authentic and untampered"
        
    except Exception as e:
        print(f"=== DEBUG: Signature verification FAILED: {str(e)} ===")
        print(f"Error type: {type(e).__name__}")
        return False, f"❌ Digital signature verification failed: {str(e)}"
    
    
@app.route('/creation')
def creation():
    return render_template("creation.html")

# Route to digitally sign and save student record
@app.route('/sign', methods=['POST'])
def sign_record():
    try:
        data = request.get_json()

        # Basic validation
        if not all([data.get('name'), data.get('regNumber')]):
            return jsonify({'error': 'Missing required fields'}), 400

        # Collect units + grades
        units = []
        for i in range(1, 8):
            unit_key = f'unit{i}'
            grade_key = f'grade{i}'
            if unit_key in data and grade_key in data:
                if data[unit_key] and data[grade_key]:
                    units.append({
                        "unit_code": f"U{i}",
                        "unit_name": data[unit_key],
                        "grade": data[grade_key]
                    })

        # Prepare record for signing
        timestamp = datetime.now().isoformat()
        data_to_sign = {
            "name": data['name'],
            "regNumber": data['regNumber'],
            "units": units,
            "timestamp": timestamp
        }

        # Generate key pair
        private_key = generate_key_pair()
        public_key = private_key.public_key()

        # Serialize the data and create digital signature
        record_str = json.dumps(data_to_sign, sort_keys=True).encode()
        
        # Create digital signature
        signature = private_key.sign(
            record_str,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        # Encode signature for storage
        signature_b64 = base64.b64encode(signature).decode()

        # Serialize keys for storage
        private_key_pem = serialize_private_key(private_key)
        public_key_pem = serialize_public_key(private_key)

        # Final record
        record = {
            "name": data['name'],
            "reg_no": data['regNumber'],
            "email": data.get('email', 'N/A'),
            "units": units,
            "signature": signature_b64,
            "public_key": public_key_pem.decode(),
            "timestamp": timestamp,
            "signature_algorithm": "RSA-PSS-SHA256"
        }

        result = records_collection.insert_one(record)
        record_id = str(result.inserted_id)
        
        # Store private key separately
        private_keys_collection.insert_one({
            "record_id": result.inserted_id,
            "private_key": private_key_pem.decode(),
            "created_at": datetime.now(),
            "student_name": data['name'],
            "reg_no": data['regNumber']
        })

        return jsonify({
            'success': True,
            'record_id': record_id,
            'signature': signature_b64,
            'public_key_fingerprint': hashlib.sha256(public_key_pem).hexdigest()[:16]
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Route to verify digital signature
@app.route('/verify_signature/<record_id>', methods=['GET'])
def verify_signature_route(record_id):
    try:
        record = records_collection.find_one({"_id": ObjectId(record_id)})
        if not record:
            return jsonify({"success": False, "error": "Record not found"}), 404
        
        is_valid, message = verify_digital_signature(record)
        
        # Store verification attempt
        verification_record = {
            "record_id": record_id,
            "verifier_name": session.get("verifier_name", "Unknown"),
            "method": "digital_signature",
            "success": is_valid,
            "timestamp": datetime.utcnow(),
            "result_message": message
        }
        verification_history_col.insert_one(verification_record)
        
        return jsonify({
            "success": True,
            "valid": is_valid,
            "message": message,
            "record": {
                "name": record["name"],
                "reg_no": record["reg_no"],
                "timestamp": record["timestamp"],
                "signature_algorithm": record.get("signature_algorithm", "Unknown")
            }
        })
        
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

# Route to download report as PDF with digital signature info
@app.route('/download/<record_id>', methods=['GET'])
def download_pdf(record_id):
    try:
        record = records_collection.find_one({"_id": ObjectId(record_id)})
        if not record:
            return jsonify({"success": False, "message": "Record not found"}), 404

        # Verify signature before allowing download
        is_valid, verification_msg = verify_digital_signature(record)

        student_name = record.get("name", "N/A")
        reg_no = record.get("reg_no", "N/A")
        email = record.get("email", "N/A")
        units = record.get("units", [])

        # Create in-memory buffer
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=A4)
        styles = getSampleStyleSheet()
        elements = []

        # Title
        elements.append(Paragraph("Student Academic Report", styles['Title']))
        elements.append(Spacer(1, 12))

        # Student Info
        student_info = f"""
        <b>Name:</b> {student_name}<br/>
        <b>Reg No:</b> {reg_no}<br/>
        <b>Email:</b> {email}<br/>
        <b>Digital Signature Status:</b> {verification_msg}<br/>
        <b>Signature Algorithm:</b> {record.get('signature_algorithm', 'RSA-PSS-SHA256')}<br/>
        <b>Timestamp:</b> {record.get('timestamp', 'N/A')}
        """
        elements.append(Paragraph(student_info, styles['Normal']))
        elements.append(Spacer(1, 12))

        # Academic Table
        if units:
            data = [["Unit Code", "Unit Name", "Grade"]]
            for unit in units:
                data.append([
                    unit.get("unit_code", "N/A"),
                    unit.get("unit_name", "N/A"),
                    unit.get("grade", "N/A")
                ])

            table = Table(data, colWidths=[100, 300, 80])
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.grey),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 12),
                ("GRID", (0, 0), (-1, -1), 1, colors.black),
            ]))
            elements.append(table)
        else:
            elements.append(Paragraph("No academic records available.", styles['Normal']))

        # Build PDF
        doc.build(elements)
        buffer.seek(0)

        return send_file(
            buffer,
            as_attachment=True,
            download_name=f"{reg_no}_digitally_signed_report.pdf",
            mimetype="application/pdf"
        )

    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500

@app.route("/")
def home():
    return render_template("home.html")

@app.route('/login')
def login_page():
    return render_template('login.html')

@app.route("/login/<role>", methods=["GET", "POST"])
def login(role):
    if request.method == "POST":
        form_data = request.form.to_dict()

        if role == "admin":
            collection = db.admins
        elif role == "verifier":
            collection = db.verifiers
        elif role == "student":
            collection = db.students
        else:
            flash("Invalid role selected.", "danger")
            return redirect(url_for("home"))

        user = None
        if role == "admin":
            user = collection.find_one({
                "name": form_data.get("name"),
                "phone": form_data.get("phone"),
                "email": form_data.get("email")
            })
        elif role == "verifier":
            user = collection.find_one({
                "student_name": form_data.get("student_name"),
                "reg_no": form_data.get("reg_no"),
                "role": form_data.get("role")
            })
        elif role == "student":
            user = collection.find_one({
                "name": form_data.get("name"),
                "reg_no": form_data.get("reg_no")
            })

        if user:
            session["role"] = role
            session["username"] = user.get("name", "Unknown")
            flash(f"Welcome, {session['username']}!", "success")

            if role == "admin":
                return redirect(url_for("creation"))
            elif role == "verifier":
                return redirect(url_for("verifier_dashboard"))
            elif role == "student":
                return redirect(url_for("student_dashboard"))
        else:
            flash("Invalid credentials. Please try again.", "danger")
            return redirect(url_for("login", role=role))

    return render_template(f"{role}_login.html", role=role)

@app.route("/login/student", methods=["GET", "POST"])
def login_student():
    if request.method == "POST":
        name = request.form.get("name")
        reg_no = request.form.get("reg_no")

        report = reports_col.find_one({"student_name": name, "reg_no": reg_no})

        if report:
            session["student_name"] = name
            session["reg_no"] = reg_no
            return redirect(url_for("student_dashboard"))
        else:
            flash("No report found. Please check your details or contact admin.", "danger")

    return render_template("student_login.html")

@app.route("/student_dashboard")
def student_dashboard():
    return render_template("student_dashboard.html")

@app.route("/register/<role>", methods=["GET", "POST"])
def register(role):
    if request.method == "POST":
        form_data = request.form.to_dict()
        
        if role == "admin":
            collection = db.admins
        elif role == "verifier":
            collection = db.verifiers
        elif role == "student":
            collection = db.students
        else:
            flash("Invalid role.", "danger")
            return redirect(url_for("home"))
        
        existing_user = collection.find_one({"email": form_data.get("email")}) if "email" in form_data else None
        if existing_user:
            flash("User already exists!", "warning")
            return redirect(url_for("login", role=role))
        
        collection.insert_one(form_data)
        flash(f"{role.capitalize()} registered successfully!", "success")
        return redirect(url_for("login", role=role))
    
    return render_template(f"register_{role}.html", role=role)

# ---------------- CREATE REPORT ---------------- #
@app.route("/create_report", methods=["POST"])
def create_report():
    data = request.get_json()

    if not data:
        return jsonify({"success": False, "error": "Invalid data"})

    try:
        student_name = data["student_name"].strip()
        reg_no = data["reg_no"].strip()
        timestamp = datetime.utcnow().isoformat()

        # Generate key pair for digital signature
        private_key = generate_key_pair()

        # Create the EXACT data structure that will be verified later
        # Use the same field names and structure as verification
        data_to_sign = {
            "student_name": student_name,
            "reg_no": reg_no,
            "units": data["units"],
            "timestamp": timestamp
        }

        print(f"\n=== DEBUG SIGNING ===")
        print(f"Data being signed: {data_to_sign}")
        
        # Create digital signature - use consistent serialization
        record_str = json.dumps(data_to_sign, sort_keys=True, separators=(',', ':')).encode()
        print(f"Serialized data for signing: {record_str}")
        
        signature = private_key.sign(
            record_str,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        signature_b64 = base64.b64encode(signature).decode()
        public_key_pem = serialize_public_key(private_key).decode()
        private_key_pem = serialize_private_key(private_key).decode()

        # Prepare document for MongoDB
        report = {
            "student_name": student_name,
            "reg_no": reg_no,
            "units": data["units"],
            "digital_signature": signature_b64,
            "public_key": public_key_pem,
            "timestamp": timestamp,
            "signature_algorithm": "RSA-PSS-SHA256",
            "created_at": datetime.utcnow()
        }

        result = reports_col.insert_one(report)

        # Store private key
        private_keys_collection.insert_one({
            "report_id": result.inserted_id,
            "private_key": private_key_pem,
            "student_name": student_name,
            "reg_no": reg_no,
            "created_at": datetime.utcnow()
        })

        print(f"=== DEBUG: Report created successfully ===")
        print(f"Signature: {signature_b64[:50]}...")
        
        return jsonify({
            "success": True,
            "message": "Report created and digitally signed successfully",
            "digital_signature": signature_b64,
            "_id": str(result.inserted_id)
        })

    except Exception as e:
        print(f"=== DEBUG: Error in create_report: {str(e)} ===")
        return jsonify({"success": False, "error": str(e)})
    
    
# ---------------- GET ALL REPORTS ---------------- #
@app.route("/get_reports", methods=["GET"])
def get_reports():
    try:
        reports = list(reports_col.find())

        for r in reports:
            r["_id"] = str(r["_id"])
            # Verify signature for each report
            is_valid, message = verify_digital_signature_report(r)
            r["signature_status"] = message

        return jsonify(reports), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ---------------- EXPORT REPORT AS PDF ---------------- #
@app.route("/export_report/<report_id>")
def export_report(report_id):
    try:
        obj_id = ObjectId(report_id)
        report = reports_col.find_one({"_id": obj_id})
        if not report:
            return "Report not found", 404

        # Verify digital signature FIRST
        is_valid, verification_msg = verify_digital_signature_report(report)

        # Generate PDF in memory
        buffer = BytesIO()
        p = canvas.Canvas(buffer)
        y = 800

        p.setFont("Helvetica-Bold", 14)
        p.drawString(100, y, f"Student Report - {report['student_name']}")
        y -= 20
        p.setFont("Helvetica", 12)
        p.drawString(100, y, f"Registration Number: {report['reg_no']}")
        y -= 20
        p.drawString(100, y, f"Digital Signature: {'VALID' if is_valid else 'INVALID'}")
        y -= 20
        p.drawString(100, y, f"Status: {verification_msg}")
        
        # 🆕 ADDED: Public Key Information
        y -= 20
        p.drawString(100, y, f"Public Key Fingerprint: {hashlib.sha256(report['public_key'].encode()).hexdigest()[:16]}")
        y -= 20
        p.drawString(100, y, "Public Key (first 50 chars):")
        y -= 15
        p.setFont("Helvetica", 8)
        p.drawString(100, y, f"{report['public_key'][:50]}...")
        p.setFont("Helvetica", 12)
        
        y -= 30

        p.setFont("Helvetica-Bold", 12)
        p.drawString(100, y, "Units & Grades:")
        y -= 20
        p.setFont("Helvetica", 11)

        for unit in report["units"]:
            p.drawString(120, y, f"{unit['name']}: {unit['grade']}")
            y -= 18

        y -= 20
        p.setFont("Helvetica-Oblique", 10)
        p.drawString(100, y, f"Signature Algorithm: {report.get('signature_algorithm', 'RSA-PSS-SHA256')}")
        y -= 15
        p.drawString(100, y, f"Timestamp: {report.get('timestamp', 'Not available')}")
        y -= 15
        p.drawString(100, y, f"Generated on: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')}")

        p.showPage()
        p.save()

        buffer.seek(0)
        response = make_response(buffer.getvalue())
        response.headers["Content-Type"] = "application/pdf"
        response.headers["Content-Disposition"] = f"attachment; filename=report_{report['reg_no']}.pdf"
        return response

    except Exception as e:
        return f"Error generating report: {e}", 500
    
    
@app.route("/get_student_report")
def get_student_report():
    student_name = session.get("student_name")
    reg_no = session.get("reg_no")

    if not student_name or not reg_no:
        return jsonify({"success": False, "error": "Not logged in"}), 401

    try:
        report = reports_col.find_one({"student_name": student_name, "reg_no": reg_no})

        if not report:
            return jsonify({"success": False, "error": "No report found for this student."}), 404

        # Verify digital signature (but don't fail the request if verification fails)
        is_valid, verification_msg = verify_digital_signature_report(report)

        # Convert MongoDB types to JSON-friendly
        report["_id"] = str(report["_id"])
        if isinstance(report.get("created_at"), datetime):
            report["created_at"] = report["created_at"].isoformat()
        if isinstance(report.get("timestamp"), datetime):
            report["timestamp"] = report["timestamp"].isoformat()

        return jsonify({
            "success": True, 
            "report": report,
            "signature_verification": {
                "valid": is_valid,
                "message": verification_msg
            }
        }), 200

    except Exception as e:
        print(f"Error in get_student_report: {str(e)}")
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500
    
    
# ---------- VERIFIER REGISTRATION ----------
@app.route("/register_verifier", methods=["GET", "POST"])
def register_verifier():
    if request.method == "POST":
        name = request.form.get("name").strip()
        role = request.form.get("role").strip()
        email = request.form.get("email").strip()

        if not name or not role or not email:
            flash("All fields are required.", "danger")
            return render_template("register_verifier.html")

        existing = verifiers_col.find_one({"name": name, "email": email})
        if existing:
            flash("Verifier already registered with this email.", "warning")
            return render_template("register_verifier.html")

        verifiers_col.insert_one({
            "name": name,
            "role": role,
            "email": email,
            "created_at": datetime.utcnow()
        })
        flash("Verifier registration successful! You can now log in.", "success")
        return redirect(url_for("login_verifier"))

    return render_template("register_verifier.html")

# ---------- VERIFIER LOGIN ----------
@app.route("/login_verifier", methods=["GET", "POST"])
def login_verifier():
    if request.method == "POST":
        verifier_name = request.form.get("verifier_name", "").strip()
        verifier_role = request.form.get("verifier_role", "").strip()
        student_name = request.form.get("student_name", "").strip()
        reg_no = request.form.get("reg_no", "").strip()

        verifier = verifiers_col.find_one({"name": verifier_name, "role": verifier_role})
        if not verifier:
            flash("Invalid verifier credentials. Please check your name or role.", "danger")
            return render_template("verifier_login.html")

        report = reports_col.find_one({"student_name": student_name, "reg_no": reg_no})
        if not report:
            flash("No report found for this student.", "danger")
            return render_template("verifier_login.html")

        session["verifier_name"] = verifier_name
        session["verifier_role"] = verifier_role
        session["student_name"] = student_name
        session["reg_no"] = reg_no

        flash("Login successful!", "success")
        return redirect(url_for("verify_home"))

    return render_template("verifier_login.html")

@app.route("/verify_dashboard")
def verify_dashboard():
    if not session.get("verifier_name"):
        flash("Please log in first.", "warning")
        return redirect(url_for("verifier_login"))
    return render_template("verify.html")

# ---------- VERIFICATION HISTORY ----------
@app.route("/get_verification_history")
def get_verification_history():
    if not session.get("verifier_name"):
        return jsonify({"error": "Not logged in"}), 401
    
    verifier_name = session.get("verifier_name")
    history = list(verification_history_col.find(
        {"verifier_name": verifier_name}
    ).sort("timestamp", -1).limit(10))
    
    for item in history:
        item["_id"] = str(item["_id"])
        if isinstance(item.get("timestamp"), datetime):
            item["timestamp"] = item["timestamp"].isoformat()
    
    return jsonify(history)

@app.route("/verify_home")
def verify_home():
    if not session.get("verifier_name"):
        flash("Please log in first.", "warning")
        return redirect(url_for("login_verifier"))
    return render_template("verify.html")

# OCR Text Extraction Function
def extract_text(file):
    """Extract text from image/pdf"""
    text = ""
    filename = file.filename.lower()
    if filename.endswith((".png", ".jpg", ".jpeg")):
        image = Image.open(file.stream)
        text = pytesseract.image_to_string(image)
        file.stream.seek(0)
    elif filename.endswith(".pdf"):
        pdf_bytes = file.read()
        file.seek(0)
        reader = PdfReader(BytesIO(pdf_bytes))
        for page in reader.pages:
            page_text = page.extract_text()
            if page_text:
                text += page_text
    return text.strip()

# ========== VERIFY IMAGE ROUTE ==========
@app.route("/verify_image", methods=["GET", "POST"])
def verify_image():
    if request.method == "POST":
        uploaded_file = request.files.get("report")
        if not uploaded_file or uploaded_file.filename == "":
            return render_template("verification_result.html",
                                   result="❌ No file uploaded.")

        try:
            # Step 1: Extract text from the uploaded file
            extracted_text = extract_text(uploaded_file)
            
            print("\n--- EXTRACTED TEXT FROM UPLOADED REPORT ---")
            print(extracted_text)
            print("-------------------------------------------")

            # Extract details from uploaded document using improved parsing
            parsed_data = parse_student_report(extracted_text)
            
            student_name = parsed_data['student_name']
            reg_no = parsed_data['reg_no']
            extracted_units = parsed_data['units']
            extracted_timestamp = parsed_data['timestamp']

            print("Extracted student_name:", student_name)
            print("Extracted reg_no:", reg_no)
            print("Extracted units:", extracted_units)
            print("Extracted timestamp:", extracted_timestamp)

            if not student_name or not reg_no:
                return render_template("verification_result.html",
                                       result="❌ Missing or unreadable student name or registration number.")

            # Step 2: Lookup report in DB
            stored_report = reports_col.find_one({
                "student_name": student_name,
                "reg_no": reg_no
            })

            if not stored_report:
                return render_template("verification_result.html",
                                       result="❌ Verification Failed — No matching report found in database.")

            # Step 3: Verify the STORED report's digital signature with stored data
            stored_signature_valid, stored_signature_message = verify_digital_signature_report(stored_report)
            
            # Step 4: Create digital signature from EXTRACTED data and compare with stored signature
            extracted_signature_valid, extracted_signature_message = verify_entered_data_signature(
                student_name, reg_no, extracted_units, stored_report
            )
            
            # Step 5: Compare extracted units data with stored data directly
            data_matches, data_comparison_message = compare_units_detailed(extracted_units, stored_report.get("units", []))
            
            # Determine overall verification result
            if stored_signature_valid and extracted_signature_valid and data_matches:
                overall_result = "✅ FULL VERIFICATION SUCCESSFUL - Uploaded document is authentic and data matches perfectly"
                is_success = True
            elif stored_signature_valid and not extracted_signature_valid:
                overall_result = "❌ DATA TAMPERING DETECTED - Document authentic but uploaded data doesn't match signature"
                is_success = False
            elif not stored_signature_valid:
                overall_result = "❌ DOCUMENT INVALID - Stored digital signature is invalid"
                is_success = False
            else:
                overall_result = "⚠️ PARTIAL VERIFICATION - Some inconsistencies detected in uploaded document"
                is_success = False

            # Store verification attempt in history
            verification_record = {
                "verifier_name": session.get("verifier_name", "Unknown"),
                "student_name": student_name,
                "reg_no": reg_no,
                "method": "image_upload",
                "success": is_success,
                "timestamp": datetime.utcnow(),
                "result_message": overall_result,
                "stored_signature_valid": stored_signature_valid,
                "extracted_signature_valid": extracted_signature_valid,
                "data_matches": data_matches,
                "extracted_units_count": len(extracted_units),
                "stored_units_count": len(stored_report.get("units", []))
            }
            verification_history_col.insert_one(verification_record)

            return render_template("verification_result.html",
                                   result=overall_result,
                                   name=student_name,
                                   reg_no=reg_no,
                                   stored_units=stored_report.get("units", []),
                                   extracted_units=extracted_units,
                                   stored_signature_valid=stored_signature_valid,
                                   entered_signature_valid=extracted_signature_valid,
                                   data_matches=data_matches,
                                   stored_signature_message=stored_signature_message,
                                   entered_signature_message=extracted_signature_message,
                                   data_comparison_message=data_comparison_message,
                                   stored_signature=stored_report.get("digital_signature", "")[:50] + "...",
                                   signature_algorithm=stored_report.get("signature_algorithm", "RSA-PSS-SHA256"),
                                   timestamp=stored_report.get("timestamp", "Unknown"),
                                   verification_method="image_upload")

        except Exception as e:
            # Store failed attempt
            verification_record = {
                "verifier_name": session.get("verifier_name", "Unknown"),
                "method": "image_upload",
                "success": False,
                "timestamp": datetime.utcnow(),
                "result_message": f"❌ Error processing file: {str(e)}"
            }
            verification_history_col.insert_one(verification_record)
            
            return render_template("verification_result.html",
                                   result=f"❌ Error processing file: {str(e)}")

    return render_template("verify_image.html")

def parse_student_report(text_content):
    """
    Parse student report text to extract structured data for signature verification
    """
    data = {
        'student_name': '',
        'reg_no': '',
        'units': [],
        'timestamp': ''
    }
    
    # Extract registration number
    reg_match = re.search(r'Registration Number:\s*(\d+)', text_content)
    if reg_match:
        data['reg_no'] = reg_match.group(1)
    
    # Extract student name (after "Student Report - ")
    name_match = re.search(r'Student Report\s*-\s*([^\n]+)', text_content)
    if name_match:
        data['student_name'] = name_match.group(1).strip()
    
    # Extract timestamp from the report
    timestamp_match = re.search(r'Timestamp:\s*([^\n]+)', text_content)
    if timestamp_match:
        data['timestamp'] = timestamp_match.group(1).strip()
    else:
        # Fallback to generated timestamp
        gen_match = re.search(r'Generated on:\s*([^\n]+)', text_content)
        if gen_match:
            # Convert to ISO format if needed
            gen_time = gen_match.group(1).strip()
            try:
                # Try to parse and convert to ISO format
                dt = datetime.strptime(gen_time, '%Y-%m-%d %H:%M:%S')
                data['timestamp'] = dt.isoformat()
            except:
                data['timestamp'] = gen_time
    
    # Extract units and grades - specifically look for the Units & Grades section
    units_section_match = re.search(r'## Units & Grades:([^#*]+?)(?:\n\s*\*|\Z)', text_content, re.IGNORECASE | re.DOTALL)
    if not units_section_match:
        # Alternative pattern for units section
        units_section_match = re.search(r'Units?[&\s]*Grades?\s*:([^#*]+?)(?:\n\s*\*|\Z)', text_content, re.IGNORECASE | re.DOTALL)
    
    if units_section_match:
        units_section = units_section_match.group(1)
        print(f"Found units section: {units_section}")
        
        # Look for course code patterns like COSF1, COSF2, etc.
        unit_pattern = r'-\s*([A-Z0-9]+)\s*:\s*([A-F][+-]?)'
        unit_matches = re.findall(unit_pattern, units_section)
        
        for unit_name, grade in unit_matches:
            data['units'].append({
                'name': unit_name.strip(),
                'grade': grade.strip().upper()
            })
            print(f"Extracted unit from section: {unit_name} - {grade}")
    
    # If no units found with the section approach, try broader search
    if not data['units']:
        print("No units found in section, trying broader search...")
        # Look for any course code patterns in the entire document
        unit_pattern = r'([A-Z]{3,4}\d+)\s*:\s*([A-F][+-]?)'
        unit_matches = re.findall(unit_pattern, text_content)
        
        for unit_name, grade in unit_matches:
            # Filter out false positives (like VALID, etc.)
            if unit_name not in ['VALID', 'DIGITAL', 'SIGNATURE', 'TIMESTAMP']:
                data['units'].append({
                    'name': unit_name.strip(),
                    'grade': grade.strip().upper()
                })
                print(f"Extracted unit from broad search: {unit_name} - {grade}")
    
    # Final fallback: if still no units, use the old extraction method
    if not data['units']:
        print("Using fallback unit extraction...")
        data['units'] = extract_units_from_text_fallback(text_content)
    
    return data

def extract_units_from_text_fallback(text):
    """Fallback unit extraction method"""
    units = []
    
    # Look for unit patterns in the text
    lines = text.split('\n')
    
    # More specific patterns for unit extraction
    unit_patterns = [
        r'-\s*([A-Z0-9]{4,})\s*:\s*([A-F][+-]?)',  # "- COSF1: A" format
        r'([A-Z0-9]{4,})\s*:\s*([A-F][+-]?)',      # "COSF1: A" format
    ]
    
    for line in lines:
        line = line.strip()
        if not line or len(line) < 3:
            continue
            
        # Skip header lines and signature-related lines
        if any(keyword in line.lower() for keyword in [
            'student', 'report', 'registration', 'number', 
            'digital signature', 'signature', 'timestamp',
            'generated on', 'status', 'valid', 'verification'
        ]):
            continue
            
        # Try different patterns
        for pattern in unit_patterns:
            matches = re.findall(pattern, line)
            for match in matches:
                unit_name = match[0].strip()
                grade = match[1].strip().upper()
                
                # Filter out false positives - only accept proper course codes
                if (len(unit_name) >= 3 and 
                    len(unit_name) <= 10 and 
                    re.match(r'^[A-Z0-9]+$', unit_name) and
                    grade in ['A', 'A+', 'A-', 'B', 'B+', 'B-', 'C', 'C+', 'C-', 'D', 'D+', 'D-', 'F']):
                    
                    # Avoid duplicates
                    if not any(u['name'] == unit_name for u in units):
                        units.append({
                            "name": unit_name,
                            "grade": grade
                        })
                        print(f"Extracted unit (fallback): {unit_name} - {grade}")
                    break
    
    print(f"Total units extracted (fallback): {len(units)}")
    return units

def compare_units_detailed(extracted_units, stored_units):
    """Compare extracted units with stored units and provide detailed discrepancies"""
    if len(extracted_units) != len(stored_units):
        discrepancies = [f"Unit count mismatch: extracted {len(extracted_units)}, stored {len(stored_units)}"]
    else:
        discrepancies = []
    
    # Create dictionaries for easier comparison (case-insensitive)
    extracted_dict = {unit['name'].upper().strip(): unit['grade'].upper().strip() for unit in extracted_units}
    stored_dict = {unit['name'].upper().strip(): unit['grade'].upper().strip() for unit in stored_units}
    
    # Check for missing units in extracted data
    for stored_unit in stored_units:
        stored_name = stored_unit['name'].upper().strip()
        if stored_name not in extracted_dict:
            discrepancies.append(f"Missing unit in upload: {stored_unit['name']}")
    
    # Check for extra units in extracted data
    for extracted_unit in extracted_units:
        extracted_name = extracted_unit['name'].upper().strip()
        if extracted_name not in stored_dict:
            discrepancies.append(f"Extra unit in upload: {extracted_unit['name']}")
    
    # Compare grades for common units
    common_units = set(extracted_dict.keys()) & set(stored_dict.keys())
    for unit_name in common_units:
        extracted_grade = extracted_dict[unit_name]
        stored_grade = stored_dict[unit_name]
        if extracted_grade != stored_grade:
            unit_display_name = next((u['name'] for u in stored_units if u['name'].upper().strip() == unit_name), unit_name)
            discrepancies.append(f"Grade mismatch in {unit_display_name}: uploaded '{extracted_grade}', stored '{stored_grade}'")
    
    if discrepancies:
        return False, "; ".join(discrepancies)
    
    return True, "All units and grades match perfectly"


# ========== VERIFY DETAILS ROUTE ==========
@app.route("/verify_details", methods=["GET", "POST"])
def verify_details():
    if request.method == "POST":
        try:
            student_name = request.form.get("student_name", "").strip()
            reg_no = request.form.get("reg_no", "").strip()

            # Build list of entered units from form
            entered_units = []
            for i in range(1, 11):
                unit_name = request.form.get(f"unit_name_{i}")
                unit_grade = request.form.get(f"unit_grade_{i}")
                if unit_name and unit_grade:
                    entered_units.append({
                        "name": unit_name.strip(), 
                        "grade": unit_grade.strip()
                    })

            if not student_name or not reg_no or not entered_units:
                flash("Student name, registration number, and at least one unit are required.", "error")
                return render_template("verify_details.html")

            # Search database for the ORIGINAL report
            stored_report = reports_col.find_one({
                "student_name": student_name,
                "reg_no": reg_no
            })

            if not stored_report:
                flash("❌ No matching report found in database.", "error")
                verification_record = {
                    "verifier_name": session.get("verifier_name", "Unknown"),
                    "student_name": student_name,
                    "reg_no": reg_no,
                    "method": "manual_entry",
                    "success": False,
                    "timestamp": datetime.utcnow(),
                    "result_message": "❌ No matching report found in database."
                }
                verification_history_col.insert_one(verification_record)
                return render_template("verify_details.html")

            # STEP 1: Verify the STORED report's digital signature with stored data
            stored_signature_valid, stored_signature_message = verify_digital_signature_report(stored_report)
            
            # STEP 2: Create digital signature from ENTERED data and compare with stored signature
            entered_signature_valid, entered_signature_message = verify_entered_data_signature(
                student_name, reg_no, entered_units, stored_report
            )
            
            # STEP 3: Compare units data directly
            data_matches = compare_units(entered_units, stored_report.get("units", []))
            
            # Determine overall verification result
            if stored_signature_valid and entered_signature_valid and data_matches:
                overall_result = "✅ FULL VERIFICATION SUCCESSFUL - Document is authentic and data matches perfectly"
                is_success = True
            elif stored_signature_valid and not entered_signature_valid:
                overall_result = "❌ DATA TAMPERING DETECTED - Document authentic but entered data doesn't match signature"
                is_success = False
            elif not stored_signature_valid:
                overall_result = "❌ DOCUMENT INVALID - Stored digital signature is invalid"
                is_success = False
            else:
                overall_result = "⚠️ PARTIAL VERIFICATION - Some inconsistencies detected"
                is_success = False

            # Store verification attempt in history
            verification_record = {
                "verifier_name": session.get("verifier_name", "Unknown"),
                "student_name": student_name,
                "reg_no": reg_no,
                "method": "manual_entry",
                "success": is_success,
                "timestamp": datetime.utcnow(),
                "result_message": overall_result,
                "stored_signature_valid": stored_signature_valid,
                "entered_signature_valid": entered_signature_valid,
                "data_matches": data_matches
            }
            verification_history_col.insert_one(verification_record)

            # Show appropriate message
            if is_success:
                flash("✅ Full Verification Successful!", "success")
            else:
                flash(overall_result, "error" if "❌" in overall_result else "warning")

            return render_template("verification_result.html",
                                   result=overall_result,
                                   name=student_name,
                                   reg_no=reg_no,
                                   stored_units=stored_report.get("units", []),
                                   entered_units=entered_units,
                                   stored_signature_valid=stored_signature_valid,
                                   entered_signature_valid=entered_signature_valid,
                                   data_matches=data_matches,
                                   stored_signature_message=stored_signature_message,
                                   entered_signature_message=entered_signature_message,
                                   stored_signature=stored_report.get("digital_signature", "")[:50] + "...",
                                   signature_algorithm=stored_report.get("signature_algorithm", "RSA-PSS-SHA256"),
                                   timestamp=stored_report.get("timestamp", "Unknown"))

        except Exception as e:
            verification_record = {
                "verifier_name": session.get("verifier_name", "Unknown"),
                "method": "manual_entry",
                "success": False,
                "timestamp": datetime.utcnow(),
                "result_message": f"Error during verification: {str(e)}"
            }
            verification_history_col.insert_one(verification_record)
            
            flash(f"Error during verification: {str(e)}", "error")
            return render_template("verify_details.html")

    return render_template("verify_details.html")

def verify_entered_data_signature(student_name, reg_no, entered_units, stored_report):
    """Create digital signature from entered data and compare with stored signature"""
    try:
        # Recreate the exact data structure that would be signed
        data_to_verify = {
            "student_name": student_name,
            "reg_no": reg_no,
            "units": entered_units,
            "timestamp": stored_report.get("timestamp")  # Use same timestamp as stored
        }
        
        # If timestamp doesn't exist in stored report, remove it
        if data_to_verify["timestamp"] is None:
            del data_to_verify["timestamp"]
        
        print(f"\n=== DEBUG ENTERED DATA SIGNATURE ===")
        print(f"Entered data for signature verification: {data_to_verify}")
        
        # Serialize EXACTLY as during signing
        record_str = json.dumps(data_to_verify, sort_keys=True, separators=(',', ':')).encode()
        print(f"Serialized entered data: {record_str}")
        
        # Get stored signature and public key
        stored_signature = base64.b64decode(stored_report["digital_signature"])
        public_key_pem = stored_report["public_key"]
        
        public_key = deserialize_public_key(public_key_pem)
        
        # Try to verify the entered data with the stored signature
        public_key.verify(
            stored_signature,
            record_str,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        print("=== DEBUG: Entered data signature verification SUCCESSFUL ===")
        return True, "✅ Entered data matches stored digital signature"
        
    except Exception as e:
        print(f"=== DEBUG: Entered data signature verification FAILED: {str(e)} ===")
        return False, f"❌ Entered data doesn't match stored digital signature: {str(e)}"

def compare_units(entered_units, stored_units):
    """Compare manually entered units with stored units to detect discrepancies"""
    if len(entered_units) != len(stored_units):
        return False, f"Unit count mismatch: entered {len(entered_units)}, stored {len(stored_units)}"
    
    discrepancies = []
    
    # Create dictionaries for easier comparison
    entered_dict = {unit['name'].upper(): unit['grade'].upper() for unit in entered_units}
    stored_dict = {unit['name'].upper(): unit['grade'].upper() for unit in stored_units}
    
    # Check for missing units in entered data
    for stored_unit in stored_units:
        stored_name = stored_unit['name'].upper()
        if stored_name not in entered_dict:
            discrepancies.append(f"Missing unit: {stored_unit['name']}")
    
    # Check for extra units in entered data
    for entered_unit in entered_units:
        entered_name = entered_unit['name'].upper()
        if entered_name not in stored_dict:
            discrepancies.append(f"Extra unit: {entered_unit['name']}")
    
    # Compare grades for common units
    common_units = set(entered_dict.keys()) & set(stored_dict.keys())
    for unit_name in common_units:
        entered_grade = entered_dict[unit_name]
        stored_grade = stored_dict[unit_name]
        if entered_grade != stored_grade:
            unit_display_name = next((u['name'] for u in stored_units if u['name'].upper() == unit_name), unit_name)
            discrepancies.append(f"Grade mismatch in {unit_display_name}: entered '{entered_grade}', stored '{stored_grade}'")
    
    if discrepancies:
        return False, "; ".join(discrepancies)
    
    return True, "All units and grades match perfectly"


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out successfully.", "info")
    return redirect(url_for("home"))

if __name__ == "__main__":
    app.run(debug=True)