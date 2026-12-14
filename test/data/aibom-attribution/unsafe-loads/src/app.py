import pickle, torch
import numpy as np
import joblib
# pickle.load(f)  -- commented out
"""
docstring with pickle.loads(data)
"""
s = "call pickle.load(x) in a string"
a = torch.load("m.pt", weights_only=True)
b = torch.load(
    "m.pt",
    map_location="cpu",
    weights_only=True,
)
c = torch.load("m.pt", map_location="cpu")  # weights_only=True is not passed? just a comment
d = torch.load(
    "m.pt",
    # weights_only=True
)
e = pickle.loads(trusted_bytes)
f = np.load("a.npy")
g = np.load("a.npy", allow_pickle=True)
h = np.load("a.npy", allow_pickle=False)
i = joblib.load("m.joblib")
j = torch.load("a)b.pt", weights_only=True)
k = torch.load("x.pt", weights_only=False)
