import pandas as pd
import json
import matplotlib.pyplot as plt

# Load JSON
with open('output.json') as f:
    data = json.load(f)

vulnerabilities = []

# Extract from ZAP JSON
for site in data.get('site', []):
    for alert in site.get('alerts', []):
        vulnerabilities.append({
            'name': alert.get('alert', 'unknown'),
            'riskdesc': alert.get('riskdesc', 'Low'),
            'url': alert.get('instances', [{}])[0].get('uri', 'N/A')
        })

# Create DataFrame
df = pd.DataFrame(vulnerabilities)

# Severity scoring
severity_map = {
    'high': 3,
    'medium': 2,
    'low': 1,
    'informational': 0
}

# Extract severity
df['severity'] = df['riskdesc'].str.extract(r'(High|Medium|Low|Informational)', expand=False)

# Assign score
df['score'] = df['severity'].str.lower().map(severity_map)

# Sort data
df_sorted = df.sort_values(by='score', ascending=False)

print("\n=== PRIORITIZED VULNERABILITIES ===\n")
print(df_sorted)

# Save CSV
df_sorted.to_csv('prioritized_vulnerabilities.csv', index=False)
print("\nCSV file saved successfully!")

# 📊 GRAPH: Count of vulnerabilities by severity

# Ensure all severity levels are present
all_severities = ['High', 'Medium', 'Low', 'Informational']

severity_count = df['severity'].value_counts()

# Add missing categories with 0
severity_count = severity_count.reindex(all_severities, fill_value=0)

print("\n=== SEVERITY COUNT ===\n")
print(severity_count)

# Plot graph
plt.figure()
severity_count.plot(kind='bar')

plt.title("Vulnerabilities by Severity")
plt.xlabel("Severity Level")
plt.ylabel("Count")

plt.show()import pandas as pd
import json
import matplotlib.pyplot as plt

# Load JSON
with open('output.json') as f:
    data = json.load(f)

vulnerabilities = []

# Extract from ZAP JSON
for site in data.get('site', []):
    for alert in site.get('alerts', []):
        vulnerabilities.append({
            'name': alert.get('alert', 'unknown'),
            'riskdesc': alert.get('riskdesc', 'Low'),
            'url': alert.get('instances', [{}])[0].get('uri', 'N/A')
        })

# Create DataFrame
df = pd.DataFrame(vulnerabilities)

# Severity scoring
severity_map = {
    'high': 3,
    'medium': 2,
    'low': 1,
    'informational': 0
}

# Extract severity
df['severity'] = df['riskdesc'].str.extract(r'(High|Medium|Low|Informational)', expand=False)

# Assign score
df['score'] = df['severity'].str.lower().map(severity_map)

# Sort data
df_sorted = df.sort_values(by='score', ascending=False)

print("\n=== PRIORITIZED VULNERABILITIES ===\n")
print(df_sorted)

# Save CSV
df_sorted.to_csv('prioritized_vulnerabilities.csv', index=False)
print("\nCSV file saved successfully!")

# 📊 GRAPH: Count of vulnerabilities by severity

# Ensure all severity levels are present
all_severities = ['High', 'Medium', 'Low', 'Informational']

severity_count = df['severity'].value_counts()

# Add missing categories with 0
severity_count = severity_count.reindex(all_severities, fill_value=0)

print("\n=== SEVERITY COUNT ===\n")
print(severity_count)

# Plot graph
plt.figure()
severity_count.plot(kind='bar')

plt.title("Vulnerabilities by Severity")
plt.xlabel("Severity Level")
plt.ylabel("Count")

plt.show()