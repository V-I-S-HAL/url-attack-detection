import pandas as pd
import numpy as np
import joblib
import re
from urllib.parse import urlparse

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report


# -------------------------------
# Load Dataset
# -------------------------------
data = pd.read_csv("dataset_phishing.csv")

data["status"] = data["status"].map({
    "legitimate": 0,
    "phishing": 1
})


# -------------------------------
# Feature Extraction
# -------------------------------
def extract_features(url):

    parsed = urlparse(url)

    hostname = parsed.netloc
    path = parsed.path

    features = {}

    features["length_url"] = len(url)
    features["nb_dots"] = url.count(".")
    features["nb_hyphens"] = url.count("-")
    features["nb_at"] = url.count("@")
    features["nb_slash"] = url.count("/")
    features["nb_underscore"] = url.count("_")
    features["nb_percent"] = url.count("%")
    features["nb_qm"] = url.count("?")
    features["nb_and"] = url.count("&")
    features["nb_eq"] = url.count("=")

    features["https_token"] = 1 if "https" in url else 0
    features["ratio_digits_url"] = sum(c.isdigit() for c in url) / len(url)

    features["prefix_suffix"] = 1 if "-" in hostname else 0

    features["nb_digits"] = sum(c.isdigit() for c in url)
    features["nb_letters"] = sum(c.isalpha() for c in url)

    features["hostname_length"] = len(hostname)
    features["path_length"] = len(path)

    # Check if hostname is IP
    features["has_ip_address"] = 1 if re.match(r"\d+\.\d+\.\d+\.\d+", hostname) else 0

    suspicious_keywords = ["login", "verify", "update", "secure", "account", "bank"]
    features["suspicious_words"] = sum(word in url.lower() for word in suspicious_keywords)

    return features


# Apply feature extraction
feature_data = data["url"].apply(extract_features)
feature_df = pd.DataFrame(feature_data.tolist())

X = feature_df
y = data["status"]

# Save feature list
selected_features = list(X.columns)


# -------------------------------
# Train-Test Split
# -------------------------------
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# -------------------------------
# Train Model
# -------------------------------
model = RandomForestClassifier(n_estimators=150, random_state=42)
model.fit(X_train, y_train)

# -------------------------------
# Evaluate
# -------------------------------
y_pred = model.predict(X_test)

print("Accuracy:", accuracy_score(y_test, y_pred))
print("\nClassification Report:\n")
print(classification_report(y_test, y_pred))

# -------------------------------
# Save
# -------------------------------
joblib.dump(model, "url_model.pkl")
joblib.dump(selected_features, "features.pkl")

print("\nModel saved successfully.")