import google.generativeai as genai
from google import genai as g2
genai.configure(api_key=os.environ["GOOGLE_API_KEY"])
m = genai.GenerativeModel("gemini-1.5-pro")
client = g2.Client(api_key="k")
client.models.generate_content(model="gemini-2.0-flash", contents="x")
