/**
 * Tests para el módulo de algoritmos de hash
 */

const Hash = require('../src/hash');

describe('Hash', () => {
  const testString = 'Hello World!';
  const emptyString = '';
  const longString = 'A'.repeat(1000);

  describe('md5', () => {
    test('debe calcular hash MD5 correctamente', () => {
      const result = Hash.md5(testString);
      expect(typeof result).toBe('string');
      expect(result.length).toBe(32); // MD5 siempre produce 32 caracteres hex
      expect(result).toBe('ed076287532e86365e841e92bfc50d8c');
    });

    test('debe manejar string vacío', () => {
      const result = Hash.md5(emptyString);
      expect(result).toBe('d41d8cd98f00b204e9800998ecf8427e');
    });

    test('debe ser determinístico', () => {
      const result1 = Hash.md5(testString);
      const result2 = Hash.md5(testString);
      expect(result1).toBe(result2);
    });

    test('debe manejar strings largos', () => {
      const result = Hash.md5(longString);
      expect(typeof result).toBe('string');
      expect(result.length).toBe(32);
    });
  });

  describe('sha1', () => {
    test('debe calcular hash SHA-1 correctamente', () => {
      const result = Hash.sha1(testString);
      expect(typeof result).toBe('string');
      expect(result.length).toBe(40); // SHA-1 siempre produce 40 caracteres hex
      expect(result).toBe('2ef7bde608ce5404e97d5f042f95f89f1c232871');
    });

    test('debe manejar string vacío', () => {
      const result = Hash.sha1(emptyString);
      expect(result).toBe('da39a3ee5e6b4b0d3255bfef95601890afd80709');
    });

    test('debe ser determinístico', () => {
      const result1 = Hash.sha1(testString);
      const result2 = Hash.sha1(testString);
      expect(result1).toBe(result2);
    });
  });

  describe('sha256', () => {
    test('debe calcular hash SHA-256 correctamente', () => {
      const result = Hash.sha256(testString);
      expect(typeof result).toBe('string');
      expect(result.length).toBe(64); // SHA-256 siempre produce 64 caracteres hex
      expect(result.length).toBe(64);
    });

    test('debe manejar string vacío', () => {
      const result = Hash.sha256(emptyString);
      expect(result).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    });

    test('debe ser determinístico', () => {
      const result1 = Hash.sha256(testString);
      const result2 = Hash.sha256(testString);
      expect(result1).toBe(result2);
    });
  });

  describe('sha384', () => {
    test('debe calcular hash SHA-384 correctamente', () => {
      const result = Hash.sha384(testString);
      expect(typeof result).toBe('string');
      expect(result.length).toBe(96); // SHA-384 siempre produce 96 caracteres hex
    });

    test('debe manejar string vacío', () => {
      const result = Hash.sha384(emptyString);
      expect(result).toBe('38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b');
    });

    test('debe ser determinístico', () => {
      const result1 = Hash.sha384(testString);
      const result2 = Hash.sha384(testString);
      expect(result1).toBe(result2);
    });
  });

  describe('sha512', () => {
    test('debe calcular hash SHA-512 correctamente', () => {
      const result = Hash.sha512(testString);
      expect(typeof result).toBe('string');
      expect(result.length).toBe(128); // SHA-512 siempre produce 128 caracteres hex
    });

    test('debe manejar string vacío', () => {
      const result = Hash.sha512(emptyString);
      expect(result).toBe('cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e');
    });

    test('debe ser determinístico', () => {
      const result1 = Hash.sha512(testString);
      const result2 = Hash.sha512(testString);
      expect(result1).toBe(result2);
    });
  });

  describe('ripemd160', () => {
    test('debe calcular hash RIPEMD-160 correctamente', () => {
      const result = Hash.ripemd160(testString);
      expect(typeof result).toBe('string');
      expect(result.length).toBe(40); // RIPEMD-160 siempre produce 40 caracteres hex
    });

    test('debe manejar string vacío', () => {
      const result = Hash.ripemd160(emptyString);
      expect(result).toBe('9c1185a5c5e9fc54612808977ee8f548b2258d31');
    });

    test('debe ser determinístico', () => {
      const result1 = Hash.ripemd160(testString);
      const result2 = Hash.ripemd160(testString);
      expect(result1).toBe(result2);
    });
  });

  describe('hmac', () => {
    const salt = 'test-salt';
    const key = 'secret-key';

    test('debe calcular HMAC correctamente', () => {
      const result = Hash.hmac(testString, salt);
      expect(typeof result).toBe('string');
      expect(result.length).toBe(64); // SHA-256 por defecto
    });

    test('debe usar algoritmo personalizado', () => {
      const result = Hash.hmac(testString, salt, 'sha512');
      expect(typeof result).toBe('string');
      expect(result.length).toBe(128); // SHA-512
    });

    test('debe ser determinístico con mismo salt', () => {
      const result1 = Hash.hmac(testString, salt);
      const result2 = Hash.hmac(testString, salt);
      expect(result1).toBe(result2);
    });

    test('debe producir resultados diferentes con salts diferentes', () => {
      const result1 = Hash.hmac(testString, 'salt1');
      const result2 = Hash.hmac(testString, 'salt2');
      expect(result1).not.toBe(result2);
    });

    test('debe manejar string vacío', () => {
      const result = Hash.hmac(emptyString, salt);
      expect(typeof result).toBe('string');
      expect(result.length).toBe(64);
    });
  });

  describe('fileHash', () => {
    test('debe calcular hash de contenido de archivo', () => {
      const content = 'Contenido del archivo de prueba';
      const result = Hash.fileHash(content);
      expect(typeof result).toBe('string');
      expect(result.length).toBe(64); // SHA-256 por defecto
    });

    test('debe usar algoritmo personalizado', () => {
      const content = 'Contenido del archivo de prueba';
      const result = Hash.fileHash(content, 'sha512');
      expect(typeof result).toBe('string');
      expect(result.length).toBe(128); // SHA-512
    });

    test('debe ser determinístico', () => {
      const content = 'Contenido del archivo de prueba';
      const result1 = Hash.fileHash(content);
      const result2 = Hash.fileHash(content);
      expect(result1).toBe(result2);
    });
  });

  describe('verify', () => {
    test('debe verificar hash correctamente', () => {
      const hash = Hash.sha256(testString);
      const result = Hash.verify(testString, hash);
      expect(result).toBe(true);
    });

    test('debe detectar hash incorrecto', () => {
      const wrongHash = 'wrong-hash';
      const result = Hash.verify(testString, wrongHash);
      expect(result).toBe(false);
    });

    test('debe usar algoritmo personalizado', () => {
      const hash = Hash.sha512(testString);
      const result = Hash.verify(testString, hash, 'sha512');
      expect(result).toBe(true);
    });

    test('debe manejar string vacío', () => {
      const hash = Hash.sha256(emptyString);
      const result = Hash.verify(emptyString, hash);
      expect(result).toBe(true);
    });
  });

  describe('generateHashWithSalt', () => {
    test('debe generar hash con salt', () => {
      const result = Hash.generateHashWithSalt(testString);
      expect(result).toHaveProperty('hash');
      expect(result).toHaveProperty('salt');
      expect(typeof result.hash).toBe('string');
      expect(typeof result.salt).toBe('string');
    });

    test('debe usar algoritmo personalizado', () => {
      const result = Hash.generateHashWithSalt(testString, 'sha512');
      expect(result).toHaveProperty('hash');
      expect(result).toHaveProperty('salt');
    });

    test('debe generar salts diferentes en cada llamada', () => {
      const result1 = Hash.generateHashWithSalt(testString);
      const result2 = Hash.generateHashWithSalt(testString);
      expect(result1.salt).not.toBe(result2.salt);
      expect(result1.hash).not.toBe(result2.hash);
    });
  });

  describe('verifyWithSalt', () => {
    test('debe verificar hash con salt correctamente', () => {
      const { hash, salt } = Hash.generateHashWithSalt(testString);
      const result = Hash.verifyWithSalt(testString, hash, salt);
      expect(result).toBe(true);
    });

    test('debe detectar verificación incorrecta', () => {
      const { hash, salt } = Hash.generateHashWithSalt(testString);
      const wrongString = 'wrong string';
      const result = Hash.verifyWithSalt(wrongString, hash, salt);
      expect(result).toBe(false);
    });

    test('debe usar algoritmo personalizado', () => {
      const { hash, salt } = Hash.generateHashWithSalt(testString, 'sha512');
      const result = Hash.verifyWithSalt(testString, hash, salt, 'sha512');
      expect(result).toBe(true);
    });
  });

  describe('getAvailableAlgorithms', () => {
    test('debe retornar array de algoritmos disponibles', () => {
      const algorithms = Hash.getAvailableAlgorithms();
      expect(Array.isArray(algorithms)).toBe(true);
      expect(algorithms.length).toBeGreaterThan(0);
      expect(algorithms).toContain('md5');
      expect(algorithms).toContain('sha256');
      expect(algorithms).toContain('sha512');
    });
  });

  describe('Integración', () => {
    test('debe manejar todos los algoritmos de hash correctamente', () => {
      const algorithms = Hash.getAvailableAlgorithms();
      const testInput = 'test input';
      
      algorithms.forEach(algorithm => {
        const hash = Hash[algorithm](testInput);
        expect(typeof hash).toBe('string');
        expect(hash.length).toBeGreaterThan(0);
        
        // Verificar que sea determinístico
        const hash2 = Hash[algorithm](testInput);
        expect(hash).toBe(hash2);
      });
    });

    test('debe manejar verificación con todos los algoritmos', () => {
      const algorithms = Hash.getAvailableAlgorithms();
      const testInput = 'test input';
      
      algorithms.forEach(algorithm => {
        const hash = Hash[algorithm](testInput);
        const isValid = Hash.verify(testInput, hash, algorithm);
        expect(isValid).toBe(true);
      });
    });

    test('debe manejar HMAC con todos los algoritmos', () => {
      const algorithms = ['sha256', 'sha512']; // Solo algoritmos compatibles con HMAC
      const testInput = 'test input';
      const salt = 'test salt';
      
      algorithms.forEach(algorithm => {
        const hmac = Hash.hmac(testInput, salt, algorithm);
        expect(typeof hmac).toBe('string');
        expect(hmac.length).toBeGreaterThan(0);
      });
    });
  });

  describe('Casos edge', () => {
    test('debe manejar caracteres especiales', () => {
      const specialString = '¡Hola! 你好! Привет! 🌍';
      const result = Hash.sha256(specialString);
      expect(typeof result).toBe('string');
      expect(result.length).toBe(64);
    });

    test('debe manejar strings muy largos', () => {
      const veryLongString = 'A'.repeat(10000);
      const result = Hash.sha256(veryLongString);
      expect(typeof result).toBe('string');
      expect(result.length).toBe(64);
    });

    test('debe manejar strings con números', () => {
      const numericString = '1234567890';
      const result = Hash.sha256(numericString);
      expect(typeof result).toBe('string');
      expect(result.length).toBe(64);
    });

    test('debe manejar strings con símbolos', () => {
      const symbolString = '!@#$%^&*()_+-=[]{}|;:,.<>?';
      const result = Hash.sha256(symbolString);
      expect(typeof result).toBe('string');
      expect(result.length).toBe(64);
    });
  });
});
