from fastapi import FastAPI, Request, HTTPException
import hmac
import hashlib
import os
import time
import jwt
import json
import requests
from github import Github, GithubException
from github.PullRequest import PullRequest
from dotenv import load_dotenv
import google.generativeai as genai

# Load environment variables from .env file
load_dotenv()

# --- Configuration ---
WEBHOOK_SECRET = os.getenv("GITHUB_WEBHOOK_SECRET")
APP_ID = os.getenv("GITHUB_APP_ID")
PRIVATE_KEY = os.getenv("GITHUB_PRIVATE_KEY")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
MAX_DIFF_SIZE = 15000 # Max characters for a file's diff to be reviewed

# Initialize FastAPI app
app = FastAPI()

# Configure the Gemini API
genai.configure(api_key=GEMINI_API_KEY)

def detect_language_from_filename(filename: str) -> str:
    """Return programming language name based on file extension."""
    ext_map = {
        ".py": "Python",
        ".js": "JavaScript",
        ".ts": "TypeScript",
        ".java": "Java",
        ".cpp": "C++",
        ".c": "C",
        ".cs": "C#",
        ".go": "Go",
        ".rb": "Ruby",
        ".php": "PHP",
        ".rs": "Rust",
        ".swift": "Swift",
        ".kt": "Kotlin",
        ".scala": "Scala",
        ".html": "HTML",
        ".css": "CSS",
        ".sql": "SQL",
        ".ipynb": "Jupyter Notebook (Python in JSON)",
    }
    for ext, lang in ext_map.items():
        if filename.endswith(ext):
            return lang
    return "Unknown"



def get_gemini_review_for_diff(code_diff: str, filename: str):

    try:
        # 1. Set up the model with JSON output mode
        generation_config = genai.GenerationConfig(response_mime_type="application/json")
        model = genai.GenerativeModel(
            'gemini-1.5-flash',
            generation_config=generation_config
        )
    except Exception as e:
        print(f"Error setting up the Gemini model: {e}")
        return None
    language = detect_language_from_filename(filename)
    # 2. Create a detailed and structured prompt
    prompt = f"""
    You are an expert {language} code reviewer. Your task is to review a code change for a single file, shown in 'git diff' format.

    File: `{filename}`  
    Language: {language}   

    Focus your review only on **newly added lines** (those starting with '+'). Provide feedback on:  
    - Bugs or logical errors  
    - Code style and readability  
    - Performance improvements  
    - Security and best practices  

    **Code Diff to Review:**
    ```diff
    {code_diff}
    ```

    **Output Instructions:**  
    - Return your response as **valid JSON**.  
    - Root key must be "reviews".  
    - Each review must have:  
      - "line": the line number from the diff (integer)  
      - "comment": the feedback text (string)  
    - If no issues are found, return: {{"reviews": []}}
    """

    # 3. Call the API and parse the response
    try:
        print(f"Sending request to Gemini API for file: {filename}...")
        response = model.generate_content(prompt)
        
        # The response text is now a guaranteed JSON string
        review_data = json.loads(response.text)
        print("Successfully received and parsed AI review.")
        return review_data

    except json.JSONDecodeError as e:
        print(f"Error: Failed to decode JSON from AI response: {e}")
        print("Raw AI Response:", response.text)
        return None
    except Exception as e:
        print(f"An unexpected error occurred while calling the Gemini API: {e}")
        return None

def get_installation_access_token(installation_id: str) -> str:
    """Authenticates as the GitHub App to get an installation access token."""
    now = int(time.time())
    jwt_payload = {
        'iat': now,
        'exp': now + (9 * 60),
        'iss': APP_ID
    }
    
    private_key_str = PRIVATE_KEY
    if PRIVATE_KEY and not PRIVATE_KEY.strip().startswith('-----BEGIN'):
        with open(PRIVATE_KEY.strip(), 'r') as f:
            private_key_str = f.read()

    app_jwt = jwt.encode(jwt_payload, private_key_str.encode('utf-8'), algorithm='RS256')

    token_url = f"https://api.github.com/app/installations/{installation_id}/access_tokens"
    headers = {
        "Authorization": f"Bearer {app_jwt}",
        "Accept": "application/vnd.github+json"
    }
    response = requests.post(token_url, headers=headers)
    response.raise_for_status() # Raise an exception for non-2xx status codes
    return response.json()['token']

@app.post("/api/webhook")
async def github_webhook(request: Request):
    # 1. Verify Webhook Signature
    signature_header = request.headers.get('X-Hub-Signature-256')
    if not signature_header:
        raise HTTPException(status_code=400, detail="X-Hub-Signature-256 header is missing!")
    
    hash_object = hmac.new(WEBHOOK_SECRET.encode('utf-8'), await request.body(), hashlib.sha256)
    if not hmac.compare_digest(signature_header.split("=", 1)[1], hash_object.hexdigest()):
        raise HTTPException(status_code=400, detail="Request signature does not match!")

    # 2. Process the Webhook Payload
    payload = await request.json()
    event = request.headers.get('X-GitHub-Event')
    print(f"Webhook received and verified! Event: {event}")

    if event == 'pull_request':
        action = payload.get('action')
        if action in ['opened', 'reopened', 'synchronize']:
            print(f"Processing PR #{payload['number']} with action: {action}")
            
            try:
                # 3. Authenticate and initialize GitHub client
                installation_id = payload['installation']['id']
                access_token = get_installation_access_token(installation_id)
                g = Github(login_or_token=access_token)

                # 4. Get PR object and its files
                repo_name = payload['repository']['full_name']
                repo = g.get_repo(repo_name)
                pr_number = payload['pull_request']['number']
                pr = repo.get_pull(pr_number)

                files = pr.get_files()
                all_review_comments = []

                # 5. Review each file individually
                # --- inside github_webhook() ---

                for file in files:
                    # Skip removed files or files with no diff
                    if file.status == 'removed' or not file.patch:
                        print(f"Skipping file: {file.filename} (removed or no diff)")
                        continue

                    if len(file.patch) > MAX_DIFF_SIZE:
                        print(f"Skipping file: {file.filename} (diff too large: {len(file.patch)} chars)")
                        continue

                    review_json = get_gemini_review_for_diff(file.patch, file.filename)

                    if review_json and "reviews" in review_json:
                        for review in review_json["reviews"]:
                            if "line" in review and "comment" in review:
                                all_review_comments.append({
                                    "path": file.filename,
                                    "body": review["comment"],
                                    "line": review["line"],
                                })
                                print(f"  > Added comment for {file.filename} at line {review['line']}")


                # 6. Post the collected comments as a single PR review
                if all_review_comments:
                    print(f"Submitting review with {len(all_review_comments)} comments.")
                    pr.create_review(
                        body="🤖 **AI Code Review**\n\nI've found a few areas for improvement. See my comments below.",
                        event="COMMENT",
                        comments=all_review_comments
                    )
                else:
                    print("No issues found by AI. Posting an approval comment.")
                    pr.create_review(
                        body="🤖 **AI Code Review**\n\nI've reviewed the changes and everything looks great! Well done.",
                        event="COMMENT" # Use "APPROVE" if you want the bot to approve
                    )

            except (GithubException, requests.exceptions.RequestException) as e:
                print(f"Error interacting with GitHub API: {e}")
                raise HTTPException(status_code=502, detail="Failed to communicate with GitHub.")
            except Exception as e:
                print(f"An unexpected error occurred: {e}")
                raise HTTPException(status_code=500, detail="An internal server error occurred.")

    return {"status": "success"}