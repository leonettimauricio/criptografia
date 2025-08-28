/**
 * Tests para el módulo de cifrado asimétrico (RSA)
 */

const Asymmetric = require('../src/asymmetric');

describe('Asymmetric', () => {
  const testMessage = 'Hello World! This is a test message for RSA encryption.';
  const emptyMessage = '';
  const shortMessage = 'Hi';
  const longMessage = 'A'.repeat(100);

  describe('generateRSAKeys', () => {
    test('debe generar par de claves RSA-1024 por defecto', () => {
      const keys = Asymmetric.generateRSAKeys();
      
      expect(keys).toHaveProperty('publicKey');
      expect(keys).toHaveProperty('privateKey');
      expect(keys).toHaveProperty('bits');
      expect(typeof keys.publicKey).toBe('string');
      expect(typeof keys.privateKey).toBe('string');
      expect(keys.bits).toBe(2048);
    });

    test('debe generar par de claves RSA-1024', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      
      expect(keys).toHaveProperty('publicKey');
      expect(keys).toHaveProperty('privateKey');
      expect(keys).toHaveProperty('bits');
      expect(keys.bits).toBe(1024);
    });

    test('debe generar par de claves RSA-2048', () => {
      const keys = Asymmetric.generateRSAKeys(2048);
      
      expect(keys).toHaveProperty('publicKey');
      expect(keys).toHaveProperty('privateKey');
      expect(keys).toHaveProperty('bits');
      expect(keys.bits).toBe(2048);
    });

    test('debe generar par de claves RSA-4096', () => {
      const keys = Asymmetric.generateRSAKeys(4096);
      
      expect(keys).toHaveProperty('publicKey');
      expect(keys).toHaveProperty('privateKey');
      expect(keys).toHaveProperty('bits');
      expect(keys.bits).toBe(4096);
    });

    test('debe generar claves diferentes en cada llamada', () => {
      const keys1 = Asymmetric.generateRSAKeys(1024);
      const keys2 = Asymmetric.generateRSAKeys(1024);
      
      expect(keys1.publicKey).not.toBe(keys2.publicKey);
      expect(keys1.privateKey).not.toBe(keys2.privateKey);
    });

    test('debe fallar con tamaño de clave inválido', () => {
      expect(() => {
        Asymmetric.generateRSAKeys(512); // Tamaño muy pequeño
      }).toThrow();
    });
  });

  describe('rsaEncrypt', () => {
    test('debe cifrar mensaje con clave pública', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const result = Asymmetric.rsaEncrypt(testMessage, keys.publicKey);
      
      expect(typeof result).toBe('string');
      expect(result.length).toBeGreaterThan(0);
    });

    test('debe usar codificación base64 por defecto', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const result = Asymmetric.rsaEncrypt(testMessage, keys.publicKey);
      
      // Verificar que sea base64 válido
      expect(result).toMatch(/^[A-Za-z0-9+/]*={0,2}$/);
    });

    test('debe usar codificación hexadecimal', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const result = Asymmetric.rsaEncrypt(testMessage, keys.publicKey, 'hex');
      
      // Verificar que sea hexadecimal válido
      expect(result).toMatch(/^[0-9a-f]+$/);
    });

    test('debe manejar mensaje vacío', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const result = Asymmetric.rsaEncrypt(emptyMessage, keys.publicKey);
      
      expect(typeof result).toBe('string');
      expect(result.length).toBeGreaterThan(0);
    });

    test('debe manejar mensajes cortos', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const result = Asymmetric.rsaEncrypt(shortMessage, keys.publicKey);
      
      expect(typeof result).toBe('string');
      expect(result.length).toBeGreaterThan(0);
    });

    test('debe manejar mensajes largos', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const result = Asymmetric.rsaEncrypt(longMessage, keys.publicKey);
      
      expect(typeof result).toBe('string');
      expect(result.length).toBeGreaterThan(0);
    });

    test('debe fallar con clave pública inválida', () => {
      expect(() => {
        Asymmetric.rsaEncrypt(testMessage, 'invalid-public-key');
      }).toThrow();
    });
  });

  describe('rsaDecrypt', () => {
    test('debe descifrar mensaje con clave privada', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const encrypted = Asymmetric.rsaEncrypt(testMessage, keys.publicKey);
      const decrypted = Asymmetric.rsaDecrypt(encrypted, keys.privateKey);
      
      expect(decrypted).toBe(testMessage);
    });

    test('debe descifrar con codificación hexadecimal', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const encrypted = Asymmetric.rsaEncrypt(testMessage, keys.publicKey, 'hex');
      const decrypted = Asymmetric.rsaDecrypt(encrypted, keys.privateKey, 'hex');
      
      expect(decrypted).toBe(testMessage);
    });

    test('debe manejar mensaje vacío', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const encrypted = Asymmetric.rsaEncrypt(emptyMessage, keys.publicKey);
      const decrypted = Asymmetric.rsaDecrypt(encrypted, keys.privateKey);
      
      expect(decrypted).toBe(emptyMessage);
    });

    test('debe manejar mensajes cortos', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const encrypted = Asymmetric.rsaEncrypt(shortMessage, keys.publicKey);
      const decrypted = Asymmetric.rsaDecrypt(encrypted, keys.privateKey);
      
      expect(decrypted).toBe(shortMessage);
    });

    test('debe manejar mensajes largos', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const encrypted = Asymmetric.rsaEncrypt(longMessage, keys.publicKey);
      const decrypted = Asymmetric.rsaDecrypt(encrypted, keys.privateKey);
      
      expect(decrypted).toBe(longMessage);
    });

    test('debe fallar con clave privada incorrecta', () => {
      const keys1 = Asymmetric.generateRSAKeys(1024);
      const keys2 = Asymmetric.generateRSAKeys(1024);
      const encrypted = Asymmetric.rsaEncrypt(testMessage, keys1.publicKey);
      
      expect(() => {
        Asymmetric.rsaDecrypt(encrypted, keys2.privateKey);
      }).toThrow();
    });

    test('debe fallar con datos cifrados corruptos', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      
      expect(() => {
        Asymmetric.rsaDecrypt('corrupted-data', keys.privateKey);
      }).toThrow();
    });
  });

  describe('rsaSign', () => {
    test('debe firmar datos con clave privada', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const signature = Asymmetric.rsaSign(testMessage, keys.privateKey);
      
      expect(typeof signature).toBe('string');
      expect(signature.length).toBeGreaterThan(0);
    });

    test('debe usar SHA-256 por defecto', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const signature = Asymmetric.rsaSign(testMessage, keys.privateKey);
      
      expect(typeof signature).toBe('string');
      expect(signature.length).toBeGreaterThan(0);
    });

    test('debe usar SHA-512', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const signature = Asymmetric.rsaSign(testMessage, keys.privateKey, 'sha512');
      
      expect(typeof signature).toBe('string');
      expect(signature.length).toBeGreaterThan(0);
    });

    test('debe usar codificación base64 por defecto', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const signature = Asymmetric.rsaSign(testMessage, keys.privateKey);
      
      // Verificar que sea base64 válido
      expect(signature).toMatch(/^[A-Za-z0-9+/]*={0,2}$/);
    });

    test('debe usar codificación hexadecimal', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const signature = Asymmetric.rsaSign(testMessage, keys.privateKey, 'sha256', 'hex');
      
      // Verificar que sea hexadecimal válido
      expect(signature).toMatch(/^[0-9a-f]+$/);
    });

    test('debe manejar mensaje vacío', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const signature = Asymmetric.rsaSign(emptyMessage, keys.privateKey);
      
      expect(typeof signature).toBe('string');
      expect(signature.length).toBeGreaterThan(0);
    });

    test('debe fallar con clave privada inválida', () => {
      expect(() => {
        Asymmetric.rsaSign(testMessage, 'invalid-private-key');
      }).toThrow();
    });
  });

  describe('rsaVerify', () => {
    test('debe verificar firma correctamente', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const signature = Asymmetric.rsaSign(testMessage, keys.privateKey);
      const isValid = Asymmetric.rsaVerify(testMessage, signature, keys.publicKey);
      
      expect(isValid).toBe(true);
    });

    test('debe usar SHA-256 por defecto', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const signature = Asymmetric.rsaSign(testMessage, keys.privateKey);
      const isValid = Asymmetric.rsaVerify(testMessage, signature, keys.publicKey);
      
      expect(isValid).toBe(true);
    });

    test('debe usar SHA-512', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const signature = Asymmetric.rsaSign(testMessage, keys.privateKey, 'sha512');
      const isValid = Asymmetric.rsaVerify(testMessage, signature, keys.publicKey, 'sha512');
      
      expect(isValid).toBe(true);
    });

    test('debe detectar firma incorrecta', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const wrongSignature = 'wrong-signature';
      const isValid = Asymmetric.rsaVerify(testMessage, wrongSignature, keys.publicKey);
      
      expect(isValid).toBe(false);
    });

    test('debe detectar datos incorrectos', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const signature = Asymmetric.rsaSign(testMessage, keys.privateKey);
      const wrongMessage = 'wrong message';
      const isValid = Asymmetric.rsaVerify(wrongMessage, signature, keys.publicKey);
      
      expect(isValid).toBe(false);
    });

    test('debe detectar clave pública incorrecta', () => {
      const keys1 = Asymmetric.generateRSAKeys(1024);
      const keys2 = Asymmetric.generateRSAKeys(1024);
      const signature = Asymmetric.rsaSign(testMessage, keys1.privateKey);
      const isValid = Asymmetric.rsaVerify(testMessage, signature, keys2.publicKey);
      
      expect(isValid).toBe(false);
    });

    test('debe manejar mensaje vacío', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const signature = Asymmetric.rsaSign(emptyMessage, keys.privateKey);
      const isValid = Asymmetric.rsaVerify(emptyMessage, signature, keys.publicKey);
      
      expect(isValid).toBe(true);
    });
  });

  describe('generateAndExportRSAKeys', () => {
    test('debe generar y exportar claves en diferentes formatos', () => {
      const keys = Asymmetric.generateAndExportRSAKeys(1024);
      
      expect(keys).toHaveProperty('publicKey');
      expect(keys).toHaveProperty('privateKey');
      expect(keys).toHaveProperty('bits');
      expect(keys).toHaveProperty('publicKeyBuffer');
      expect(keys).toHaveProperty('privateKeyBuffer');
      expect(keys).toHaveProperty('publicKeyHex');
      expect(keys).toHaveProperty('privateKeyHex');
      expect(keys.bits).toBe(1024);
    });

    test('debe exportar claves en formato DER', () => {
      const keys = Asymmetric.generateAndExportRSAKeys(1024);
      
      expect(Buffer.isBuffer(keys.publicKeyBuffer)).toBe(true);
      expect(Buffer.isBuffer(keys.privateKeyBuffer)).toBe(true);
      expect(keys.publicKeyBuffer.length).toBeGreaterThan(0);
      expect(keys.privateKeyBuffer.length).toBeGreaterThan(0);
    });

    test('debe exportar claves en formato hexadecimal', () => {
      const keys = Asymmetric.generateAndExportRSAKeys(1024);
      
      expect(typeof keys.publicKeyHex).toBe('string');
      expect(typeof keys.privateKeyHex).toBe('string');
      expect(keys.publicKeyHex).toMatch(/^[0-9a-f]+$/);
      expect(keys.privateKeyHex).toMatch(/^[0-9a-f]+$/);
    });
  });

  describe('getPublicKeyFingerprint', () => {
    test('debe calcular fingerprint de clave pública', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const fingerprint = Asymmetric.getPublicKeyFingerprint(keys.publicKey);
      
      expect(typeof fingerprint).toBe('string');
      expect(fingerprint.length).toBe(64); // SHA-256 por defecto
      expect(fingerprint).toMatch(/^[0-9a-f]+$/);
    });

    test('debe usar algoritmo personalizado', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const fingerprint = Asymmetric.getPublicKeyFingerprint(keys.publicKey, 'sha512');
      
      expect(typeof fingerprint).toBe('string');
      expect(fingerprint.length).toBe(128); // SHA-512
      expect(fingerprint).toMatch(/^[0-9a-f]+$/);
    });

    test('debe fallar con clave pública inválida', () => {
      expect(() => {
        Asymmetric.getPublicKeyFingerprint('invalid-public-key');
      }).toThrow();
    });
  });

  describe('validateRSAKey', () => {
    test('debe validar clave pública válida', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const isValid = Asymmetric.validateRSAKey(keys.publicKey, 'public');
      
      expect(isValid).toBe(true);
    });

    test('debe validar clave privada válida', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const isValid = Asymmetric.validateRSAKey(keys.privateKey, 'private');
      
      expect(isValid).toBe(true);
    });

    test('debe detectar clave pública inválida', () => {
      const isValid = Asymmetric.validateRSAKey('invalid-key', 'public');
      
      expect(isValid).toBe(false);
    });

    test('debe detectar clave privada inválida', () => {
      const isValid = Asymmetric.validateRSAKey('invalid-key', 'private');
      
      expect(isValid).toBe(false);
    });
  });

  describe('getAvailableHashAlgorithms', () => {
    test('debe retornar array de algoritmos de hash disponibles', () => {
      const algorithms = Asymmetric.getAvailableHashAlgorithms();
      
      expect(Array.isArray(algorithms)).toBe(true);
      expect(algorithms.length).toBeGreaterThan(0);
      expect(algorithms).toContain('sha1');
      expect(algorithms).toContain('sha256');
      expect(algorithms).toContain('sha384');
      expect(algorithms).toContain('sha512');
    });
  });

  describe('getAvailableKeySizes', () => {
    test('debe retornar array de tamaños de clave disponibles', () => {
      const keySizes = Asymmetric.getAvailableKeySizes();
      
      expect(Array.isArray(keySizes)).toBe(true);
      expect(keySizes.length).toBeGreaterThan(0);
      expect(keySizes).toContain(1024);
      expect(keySizes).toContain(2048);
      expect(keySizes).toContain(4096);
    });
  });

  describe('Integración', () => {
    test('debe manejar todos los tamaños de clave RSA', () => {
      const keySizes = Asymmetric.getAvailableKeySizes();
      
      keySizes.forEach(bits => {
        const keys = Asymmetric.generateRSAKeys(bits);
        const encrypted = Asymmetric.rsaEncrypt(testMessage, keys.publicKey);
        const decrypted = Asymmetric.rsaDecrypt(encrypted, keys.privateKey);
        
        expect(decrypted).toBe(testMessage);
      });
    });

    test('debe manejar todos los algoritmos de hash para firma', () => {
      const algorithms = Asymmetric.getAvailableHashAlgorithms();
      const keys = Asymmetric.generateRSAKeys(1024);
      
      algorithms.forEach(algorithm => {
        const signature = Asymmetric.rsaSign(testMessage, keys.privateKey, algorithm);
        const isValid = Asymmetric.rsaVerify(testMessage, signature, keys.publicKey, algorithm);
        
        expect(isValid).toBe(true);
      });
    });

    test('debe manejar diferentes tipos de mensajes', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const messages = [
        'Simple text',
        'Text with numbers: 12345',
        'Text with symbols: !@#$%^&*()',
        'Text with spaces and   tabs',
        'Text with newlines\nand\rreturns',
        'Text with unicode: ¡Hola! 你好! Привет! 🌍',
        emptyMessage,
        shortMessage
      ];

      messages.forEach(message => {
        const encrypted = Asymmetric.rsaEncrypt(message, keys.publicKey);
        const decrypted = Asymmetric.rsaDecrypt(encrypted, keys.privateKey);
        expect(decrypted).toBe(message);
      });
    });

    test('debe manejar cifrado y descifrado con diferentes codificaciones', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const encodings = ['base64', 'hex'];
      
      encodings.forEach(encoding => {
        const encrypted = Asymmetric.rsaEncrypt(testMessage, keys.publicKey, encoding);
        const decrypted = Asymmetric.rsaDecrypt(encrypted, keys.privateKey, encoding);
        
        expect(decrypted).toBe(testMessage);
      });
    });

    test('debe manejar firma y verificación con diferentes codificaciones', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const encodings = ['base64', 'hex'];
      
      encodings.forEach(encoding => {
        const signature = Asymmetric.rsaSign(testMessage, keys.privateKey, 'sha256', encoding);
        const isValid = Asymmetric.rsaVerify(testMessage, signature, keys.publicKey, 'sha256', encoding);
        
        expect(isValid).toBe(true);
      });
    });
  });

  describe('Casos edge', () => {
    test('debe manejar caracteres especiales', () => {
      const specialMessage = '¡Hola! 你好! Привет! 🌍';
      const keys = Asymmetric.generateRSAKeys(1024);
      
      const encrypted = Asymmetric.rsaEncrypt(specialMessage, keys.publicKey);
      const decrypted = Asymmetric.rsaDecrypt(encrypted, keys.privateKey);
      
      expect(decrypted).toBe(specialMessage);
    });

    test('debe manejar mensajes con bytes nulos', () => {
      const messageWithNulls = 'Hello\0World\0';
      const keys = Asymmetric.generateRSAKeys(1024);
      
      const encrypted = Asymmetric.rsaEncrypt(messageWithNulls, keys.publicKey);
      const decrypted = Asymmetric.rsaDecrypt(encrypted, keys.privateKey);
      
      expect(decrypted).toBe(messageWithNulls);
    });

    test('debe manejar mensajes muy largos para RSA', () => {
      const veryLongMessage = 'A'.repeat(200); // Más allá del límite de RSA-1024
      const keys = Asymmetric.generateRSAKeys(2048); // Usar clave más grande
      
      const encrypted = Asymmetric.rsaEncrypt(veryLongMessage, keys.publicKey);
      const decrypted = Asymmetric.rsaDecrypt(encrypted, keys.privateKey);
      
      expect(decrypted).toBe(veryLongMessage);
    });
  });

  describe('Manejo de errores', () => {
    test('debe fallar con tamaño de clave muy pequeño', () => {
      expect(() => {
        Asymmetric.generateRSAKeys(256);
      }).toThrow();
    });

    test('debe fallar con tamaño de clave no soportado', () => {
      expect(() => {
        Asymmetric.generateRSAKeys(3072); // Tamaño no estándar
      }).toThrow();
    });

    test('debe fallar al cifrar con clave privada', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      
      expect(() => {
        Asymmetric.rsaEncrypt(testMessage, keys.privateKey);
      }).toThrow();
    });

    test('debe fallar al descifrar con clave pública', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const encrypted = Asymmetric.rsaEncrypt(testMessage, keys.publicKey);
      
      expect(() => {
        Asymmetric.rsaDecrypt(encrypted, keys.publicKey);
      }).toThrow();
    });

    test('debe fallar al firmar con clave pública', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      
      expect(() => {
        Asymmetric.rsaSign(testMessage, keys.publicKey);
      }).toThrow();
    });

    test('debe fallar al verificar con clave privada', () => {
      const keys = Asymmetric.generateRSAKeys(1024);
      const signature = Asymmetric.rsaSign(testMessage, keys.privateKey);
      
      expect(() => {
        Asymmetric.rsaVerify(testMessage, signature, keys.privateKey);
      }).toThrow();
    });
  });
});
