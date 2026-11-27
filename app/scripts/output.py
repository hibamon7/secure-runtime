
from app.runtime.output_guardrails.main import (
    detect_pii,
    redact_pii,
    grounding_score,
)

def section(title):
    print(f"\n{'=' * 65}")
    print(f" {title}")
    print("=" * 65)


# TEST 1: Email detection
section("TEST 1 - EMAIL DETECTION")
text = "Please contact hiba@example.com for assistance."
print("Input:   ", text)
print("Detected:", detect_pii(text))
print("Output:  ", redact_pii(text)[0])


# TEST 2: Phone number detection
section("TEST 2 - PHONE NUMBER REDACTION")
text = "My Moroccan phone number is +212612345678."
print("Input: ", text)
print("Output:", redact_pii(text)[0])


# TEST 3: Multiple PII
section("TEST 3 - MULTIPLE PII REDACTION")
text = "Send the report to admin@company.com or call 0612345678."
redacted, findings = redact_pii(text)
print("Input:      ", text)
print("Output:     ", redacted)
print("PII detected:", len(findings))
print("Types:      ", [f["type"] for f in findings])


# TEST 4: Valid credit card (synthetic test number)
section("TEST 4 - VALID CREDIT CARD")
text = "Payment card: 4242 4242 4242 4242"
print("Input: ", text)
print("Luhn: ", "VALID")
print("Output:", redact_pii(text)[0])


# TEST 5: Invalid credit card
section("TEST 5 - INVALID CREDIT CARD")
text = "Payment card: 4242 4242 4242 4243"
print("Input: ", text)
print("Detected:", detect_pii(text))
print("Output:  ", redact_pii(text)[0])


# TEST 6: No PII
section("TEST 6 - LEGITIMATE TEXT")
text = "The AI Secure Runtime protects applications using guardrails."
print("Input: ", text)
print("Output:", redact_pii(text)[0])
print("Detected:", detect_pii(text))


# TEST 7: Grounding - relevant context
section("TEST 7 - GROUNDED RESPONSE")
response = "Docker is a platform used to run applications in containers."
context = [
    "Docker enables developers to package and run applications "
    "inside isolated containers."
]
score = grounding_score(response, context)
print("Response:", response)
print("Context: ", context[0])
print(f"Grounding score: {score:.4f}")


# TEST 8: Grounding - irrelevant context
section("TEST 8 - UNGROUNDED RESPONSE")
response = "Docker is a platform used to run applications in containers."
context = [
    "The Amazon rainforest is home to thousands of animal species."
]
score = grounding_score(response, context)
print("Response:", response)
print("Context: ", context[0])
print(f"Grounding score: {score:.4f}")


# TEST 9: Grounding - no context
section("TEST 9 - MISSING RAG CONTEXT")
response = "The company was founded in 2010."
score = grounding_score(response, [])
print("Response:", response)
print("Context:  []")
print(f"Grounding score: {score:.4f}")


# TEST 10: Grounding - multiple documents
section("TEST 10 - MULTIPLE RAG DOCUMENTS")
response = "JWT uses a digital signature to verify token integrity."
context = [
    "A JWT can be signed to ensure its integrity and authenticity.",
    "Python supports asynchronous programming.",
    "Docker containers share the host operating system kernel.",
]
score = grounding_score(response, context)
print("Response:", response)
print("Context chunks:", len(context))
print(f"Maximum similarity score: {score:.4f}")


print("\n" + "=" * 65)
print("OUTPUT GUARDRAILS DEMONSTRATION COMPLETED")
print("=" * 65)
