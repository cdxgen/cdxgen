class Fake:
    def load(self, value):
        return value


pickle = Fake()
np = Fake()
torch = Fake()
a = pickle.load("x")
b = np.load("a.npy", allow_pickle=True)
c = torch.load("m.pt")
