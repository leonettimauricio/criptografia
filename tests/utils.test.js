/**
 * Tests para el módulo de utilidades criptográficas
 */

const CryptoUtils = require('../src/utils');

describe('CryptoUtils', () => {
  describe('generateSalt', () => {
    test('debe generar un salt de longitud por defecto', () => {
      const salt = CryptoUtils.generateSalt();
      expect(salt).toBeDefined();
      expect(typeof salt).toBe('string');
      expect(salt.length).toBe(32); // 16 bytes * 2 (hex)
    });

    test('debe generar un salt de longitud personalizada', () => {
      const salt = CryptoUtils.generateSalt(8);
      expect(salt).toBeDefined();
      expect(typeof salt).toBe('string');
      expect(salt.length).toBe(16); // 8 bytes * 2 (hex)
    });

    test('debe generar salts diferentes en cada llamada', () => {
      const salt1 = CryptoUtils.generateSalt();
      const salt2 = CryptoUtils.generateSalt();
      expect(salt1).not.toBe(salt2);
    });
  });

  describe('generateKey', () => {
    test('debe generar una clave de longitud por defecto', () => {
      const key = CryptoUtils.generateKey();
      expect(key).toBeDefined();
      expect(typeof key).toBe('string');
      expect(key.length).toBe(64); // 32 bytes * 2 (hex)
    });

    test('debe generar una clave de longitud personalizada', () => {
      const key = CryptoUtils.generateKey(16);
      expect(key).toBeDefined();
      expect(typeof key).toBe('string');
      expect(key.length).toBe(32); // 16 bytes * 2 (hex)
    });

    test('debe generar claves diferentes en cada llamada', () => {
      const key1 = CryptoUtils.generateKey();
      const key2 = CryptoUtils.generateKey();
      expect(key1).not.toBe(key2);
    });
  });

  describe('stringToBuffer', () => {
    test('debe convertir string a Buffer', () => {
      const input = 'test string';
      const result = CryptoUtils.stringToBuffer(input);
      expect(Buffer.isBuffer(result)).toBe(true);
      expect(result.toString()).toBe(input);
    });

    test('debe retornar Buffer si ya es un Buffer', () => {
      const input = Buffer.from('test');
      const result = CryptoUtils.stringToBuffer(input);
      expect(result).toBe(input);
    });

    test('debe manejar string vacío', () => {
      const input = '';
      const result = CryptoUtils.stringToBuffer(input);
      expect(Buffer.isBuffer(result)).toBe(true);
      expect(result.toString()).toBe(input);
    });
  });

  describe('bufferToString', () => {
    test('debe convertir Buffer a string', () => {
      const input = Buffer.from('test string');
      const result = CryptoUtils.bufferToString(input);
      expect(typeof result).toBe('string');
      expect(result).toBe('test string');
    });

    test('debe retornar string si ya es un string', () => {
      const input = 'test string';
      const result = CryptoUtils.bufferToString(input);
      expect(result).toBe(input);
    });

    test('debe manejar Buffer vacío', () => {
      const input = Buffer.alloc(0);
      const result = CryptoUtils.bufferToString(input);
      expect(result).toBe('');
    });
  });

  describe('pkcs7Pad', () => {
    test('debe aplicar padding PKCS7 correctamente', () => {
      const data = Buffer.from('test');
      const blockSize = 8;
      const result = CryptoUtils.pkcs7Pad(data, blockSize);
      
      expect(result.length).toBe(8);
      expect(result[7]).toBe(4); // 4 bytes de padding
    });

    test('debe manejar datos que ya son múltiplos del tamaño del bloque', () => {
      const data = Buffer.from('testtest'); // 8 bytes
      const blockSize = 8;
      const result = CryptoUtils.pkcs7Pad(data, blockSize);
      
      expect(result.length).toBe(16);
      expect(result[15]).toBe(8); // 8 bytes de padding
    });

    test('debe manejar datos vacíos', () => {
      const data = Buffer.alloc(0);
      const blockSize = 8;
      const result = CryptoUtils.pkcs7Pad(data, blockSize);
      
      expect(result.length).toBe(8);
      expect(result[7]).toBe(8); // 8 bytes de padding
    });
  });

  describe('pkcs7Unpad', () => {
    test('debe remover padding PKCS7 correctamente', () => {
      const paddedData = Buffer.from([116, 101, 115, 116, 4, 4, 4, 4]); // "test" + padding
      const result = CryptoUtils.pkcs7Unpad(paddedData);
      
      expect(result.toString()).toBe('test');
    });

    test('debe manejar datos sin padding', () => {
      const data = Buffer.from('test');
      const result = CryptoUtils.pkcs7Unpad(data);
      
      expect(result.toString()).toBe('test');
    });
  });

  describe('toBase64', () => {
    test('debe convertir string a base64', () => {
      const input = 'Hello World!';
      const result = CryptoUtils.toBase64(input);
      expect(typeof result).toBe('string');
      expect(result).toBe('SGVsbG8gV29ybGQh');
    });

    test('debe manejar string vacío', () => {
      const input = '';
      const result = CryptoUtils.toBase64(input);
      expect(result).toBe('');
    });

    test('debe manejar caracteres especiales', () => {
      const input = '¡Hola! 你好! Привет!';
      const result = CryptoUtils.toBase64(input);
      expect(typeof result).toBe('string');
      expect(result.length).toBeGreaterThan(0);
    });
  });

  describe('fromBase64', () => {
    test('debe convertir base64 a string', () => {
      const input = 'SGVsbG8gV29ybGQh';
      const result = CryptoUtils.fromBase64(input);
      expect(result).toBe('Hello World!');
    });

    test('debe manejar base64 vacío', () => {
      const input = '';
      const result = CryptoUtils.fromBase64(input);
      expect(result).toBe('');
    });

    test('debe ser reversible con toBase64', () => {
      const original = 'Test string with special chars: !@#$%^&*()';
      const base64 = CryptoUtils.toBase64(original);
      const result = CryptoUtils.fromBase64(base64);
      expect(result).toBe(original);
    });
  });

  describe('toHex', () => {
    test('debe convertir string a hexadecimal', () => {
      const input = 'Hello';
      const result = CryptoUtils.toHex(input);
      expect(typeof result).toBe('string');
      expect(result).toBe('48656c6c6f');
    });

    test('debe manejar string vacío', () => {
      const input = '';
      const result = CryptoUtils.toHex(input);
      expect(result).toBe('');
    });

    test('debe ser reversible con fromHex', () => {
      const original = 'Test string';
      const hex = CryptoUtils.toHex(original);
      const result = CryptoUtils.fromHex(hex);
      expect(result).toBe(original);
    });
  });

  describe('fromHex', () => {
    test('debe convertir hexadecimal a string', () => {
      const input = '48656c6c6f';
      const result = CryptoUtils.fromHex(input);
      expect(result).toBe('Hello');
    });

    test('debe manejar hexadecimal vacío', () => {
      const input = '';
      const result = CryptoUtils.fromHex(input);
      expect(result).toBe('');
    });
  });

  describe('validateKeyLength', () => {
    test('debe validar longitud de clave correctamente', () => {
      const key = '1234567890123456'; // 16 bytes
      const result = CryptoUtils.validateKeyLength(key, 16);
      expect(result).toBe(true);
    });

    test('debe detectar longitud incorrecta', () => {
      const key = '1234567890123456'; // 16 bytes
      const result = CryptoUtils.validateKeyLength(key, 32);
      expect(result).toBe(false);
    });

    test('debe manejar clave vacía', () => {
      const key = '';
      const result = CryptoUtils.validateKeyLength(key, 16);
      expect(result).toBe(false);
    });
  });

  describe('generateIV', () => {
    test('debe generar IV de longitud por defecto', () => {
      const iv = CryptoUtils.generateIV();
      expect(Buffer.isBuffer(iv)).toBe(true);
      expect(iv.length).toBe(16);
    });

    test('debe generar IV de longitud personalizada', () => {
      const iv = CryptoUtils.generateIV(8);
      expect(Buffer.isBuffer(iv)).toBe(true);
      expect(iv.length).toBe(8);
    });

    test('debe generar IVs diferentes en cada llamada', () => {
      const iv1 = CryptoUtils.generateIV();
      const iv2 = CryptoUtils.generateIV();
      expect(iv1).not.toEqual(iv2);
    });
  });

  describe('Integración', () => {
    test('debe manejar conversiones múltiples correctamente', () => {
      const original = 'Test string for multiple conversions';
      
      // String -> Buffer -> String
      const buffer = CryptoUtils.stringToBuffer(original);
      const backToString = CryptoUtils.bufferToString(buffer);
      expect(backToString).toBe(original);
      
      // String -> Base64 -> String
      const base64 = CryptoUtils.toBase64(original);
      const fromBase64 = CryptoUtils.fromBase64(base64);
      expect(fromBase64).toBe(original);
      
      // String -> Hex -> String
      const hex = CryptoUtils.toHex(original);
      const fromHex = CryptoUtils.fromHex(hex);
      expect(fromHex).toBe(original);
    });

    test('debe generar datos aleatorios únicos', () => {
      const salts = [];
      const keys = [];
      const ivs = [];
      
      for (let i = 0; i < 10; i++) {
        salts.push(CryptoUtils.generateSalt());
        keys.push(CryptoUtils.generateKey());
        ivs.push(CryptoUtils.generateIV());
      }
      
      // Verificar que todos sean únicos
      expect(new Set(salts).size).toBe(10);
      expect(new Set(keys).size).toBe(10);
      expect(new Set(ivs.map(iv => iv.toString('hex'))).size).toBe(10);
    });
  });
});
