from flask import Flask, render_template, request, jsonify
import pickle
import pandas as pd
from features import extract_features

# Load models
svm_model = pickle.load(open('svm_model.pkl', 'rb'))
rf_model = pickle.load(open('rf_model.pkl', 'rb'))
xgb_model = pickle.load(open('xgb_model.pkl', 'rb'))

# Label mapping (update if needed based on your LabelEncoder)
label_map = {0: "benign", 1: "defacement", 2: "malware", 3: "phishing"}

app = Flask(__name__)

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/predict', methods=['POST'])
def predict():
    input_url = request.form.get('url')
    if not input_url:
        return jsonify({'error': 'No URL provided'}), 400

    try:
        features = extract_features(input_url)
        result = {
            'SVM': label_map[svm_model.predict(features)[0]],
            'Random Forest': label_map[rf_model.predict(features)[0]],
            'XGBoost': label_map[xgb_model.predict(features)[0]]
        }
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True)
