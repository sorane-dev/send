export interface KemAlgorithm {
  lengths: {
    seed: number;
    publicKey: number;
    secretKey: number;
    msg: number;
    msgRand: number;
    cipherText: number;
  };
  getPublicKey(secretKey: Uint8Array): Uint8Array;
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  encapsulate(publicKey: Uint8Array, msg?: Uint8Array): {
    cipherText: Uint8Array;
    sharedSecret: Uint8Array;
  };
  decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array;
}

export declare const ml_kem768_x25519: KemAlgorithm;
export declare const ml_kem1024: KemAlgorithm;
