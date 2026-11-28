
from pathlib import Path
from app.analyzers.file_analyzer import analyze_file

# Create a harmless test file
sample = Path("samples/hello.txt")
sample.parent.mkdir(exist_ok=True)

sample.write_text(
    "MALTRACE static analysis test file.",
    encoding="utf-8"
)

# Analyze the file
result = analyze_file(str(sample))

print("\n========== MALTRACE ANALYSIS ==========")

for key, value in result.items():
    print(f"{key}: {value}")

print("=======================================")
