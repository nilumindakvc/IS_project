import random

class DiffieHellman:

    def __init__(self, p,g):
        #p - prime number value
        #g - generator value
        self.p = p
        self.g = g

        self.private_key = None
        self.public_key = None

    def generate_private_key(self):
        #1 < private_key < p-1  ,a necessary condition
        self.private_key = random.randint(2,self.p-2)

    def generate_public_key(self):
        #third parameter for the modules operation
        self.public_key = pow(self.g, self.private_key, self.p)
        return self.public_key

    def generate_key_pair(self):
        self.generate_private_key()
        return self.generate_public_key()

    def compute_shared_secret(self,other_public_key):
        return pow(other_public_key, self.private_key, self.p)
