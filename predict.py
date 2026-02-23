import pandas as pd
import joblib

# Load model
model = joblib.load("url_model.pkl")

# Example: manually enter feature values (temporary test)
# For now we take first row from dataset
data = pd.read_csv("dataset_phishing.csv")

data["status"] = data["status"].map({
    "legitimate": 0,
    "phishing": 1
})

X = data.drop(["url", "status"], axis=1)

sample = X.iloc[[0]]

prediction = model.predict(sample)
probability = model.predict_proba(sample)

confidence = max(probability[0]) * 100

if prediction[0] == 1:
    print(f"Phishing URL ⚠️ | Confidence: {confidence:.2f}%")
else:
    print(f"Legitimate URL ✅ | Confidence: {confidence:.2f}%")