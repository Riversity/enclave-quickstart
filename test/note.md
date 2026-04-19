the procedure is

```
python3 nuke_elf.py enclave.so --function ??? --ou
tput enclave.nuked.so

make nuke (that is $(SGX_ENCLAVE_SIGNER) sign -key private-key.pem -enclave enclave.nuked.so -out enclave.signed.so -config enclave.config.xml)

./app
```

the expected output begins with
"""Exception handler registered successfully.
Exception occurred in enclave:"""

kill if the process do not end in 2s.
