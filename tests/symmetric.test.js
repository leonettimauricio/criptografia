/**
 * Tests para el módulo de cifrado simétrico
 */

const Symmetric = require('../src/symmetric');

describe('Symmetric', () => {
  const testMessage = 'Hello World! This is a test message for encryption.';
  const emptyMessage = '';
  const longMessage = 'A'.repeat(1000);

  describe('AES', () => {
    describe('aesEncrypt', () => {
      test('debe cifrar mensaje con AES-256 por defecto', () => {
        const key = Symmetric.generateAESKey(256);
        const result = Symmetric.aesEncrypt(testMessage, key);
        
        expect(result).toHaveProperty('encrypted');
        expect(result).toHaveProperty('iv');
        expect(result).toHaveProperty('algorithm');
        expect(typeof result.encrypted).toBe('string');
        expect(typeof result.iv).toBe('string');
        expect(result.algorithm).toBe('aes-256-cbc');
      });

      test('debe cifrar con AES-128', () => {
        const key = Symmetric.generateAESKey(128);
        const result = Symmetric.aesEncrypt(testMessage, key, 'aes-128-cbc');
        
        expect(result.algorithm).toBe('aes-128-cbc');
        expect(typeof result.encrypted).toBe('string');
        expect(typeof result.iv).toBe('string');
      });

      test('debe cifrar con AES-192', () => {
        const key = Symmetric.generateAESKey(192);
        const result = Symmetric.aesEncrypt(testMessage, key, 'aes-192-cbc');
        
        expect(result.algorithm).toBe('aes-192-cbc');
        expect(typeof result.encrypted).toBe('string');
        expect(typeof result.iv).toBe('string');
      });

      test('debe usar codificación base64', () => {
        const key = Symmetric.generateAESKey(256);
        const result = Symmetric.aesEncrypt(testMessage, key, 'aes-256-cbc', 'base64');
        
        expect(result.algorithm).toBe('aes-256-cbc');
        expect(typeof result.encrypted).toBe('string');
        expect(typeof result.iv).toBe('string');
      });

      test('debe manejar mensaje vacío', () => {
        const key = Symmetric.generateAESKey(256);
        const result = Symmetric.aesEncrypt(emptyMessage, key);
        
        expect(result).toHaveProperty('encrypted');
        expect(result).toHaveProperty('iv');
        expect(result).toHaveProperty('algorithm');
      });

      test('debe manejar mensajes largos', () => {
        const key = Symmetric.generateAESKey(256);
        const result = Symmetric.aesEncrypt(longMessage, key);
        
        expect(result).toHaveProperty('encrypted');
        expect(result).toHaveProperty('iv');
        expect(result).toHaveProperty('algorithm');
      });

      test('debe generar IVs diferentes en cada cifrado', () => {
        const key = Symmetric.generateAESKey(256);
        const result1 = Symmetric.aesEncrypt(testMessage, key);
        const result2 = Symmetric.aesEncrypt(testMessage, key);
        
        expect(result1.iv).not.toBe(result2.iv);
        expect(result1.encrypted).not.toBe(result2.encrypted);
      });
    });

    describe('aesDecrypt', () => {
      test('debe descifrar mensaje AES correctamente', () => {
        const key = Symmetric.generateAESKey(256);
        const encrypted = Symmetric.aesEncrypt(testMessage, key);
        const decrypted = Symmetric.aesDecrypt(encrypted, key);
        
        expect(decrypted).toBe(testMessage);
      });

      test('debe descifrar con codificación base64', () => {
        const key = Symmetric.generateAESKey(256);
        const encrypted = Symmetric.aesEncrypt(testMessage, key, 'aes-256-cbc', 'base64');
        const decrypted = Symmetric.aesDecrypt(encrypted, key, 'aes-256-cbc', 'base64');
        
        expect(decrypted).toBe(testMessage);
      });

      test('debe manejar mensaje vacío', () => {
        const key = Symmetric.generateAESKey(256);
        const encrypted = Symmetric.aesEncrypt(emptyMessage, key);
        const decrypted = Symmetric.aesDecrypt(encrypted, key);
        
        expect(decrypted).toBe(emptyMessage);
      });

      test('debe manejar mensajes largos', () => {
        const key = Symmetric.generateAESKey(256);
        const encrypted = Symmetric.aesEncrypt(longMessage, key);
        const decrypted = Symmetric.aesDecrypt(encrypted, key);
        
        expect(decrypted).toBe(longMessage);
      });

      test('debe fallar con clave incorrecta', () => {
        const key1 = Symmetric.generateAESKey(256);
        const key2 = Symmetric.generateAESKey(256);
        const encrypted = Symmetric.aesEncrypt(testMessage, key1);
        
        expect(() => {
          Symmetric.aesDecrypt(encrypted, key2);
        }).toThrow();
      });

      test('debe fallar con datos cifrados corruptos', () => {
        const key = Symmetric.generateAESKey(256);
        const corruptedData = {
          encrypted: 'corrupted-data',
          iv: 'corrupted-iv',
          algorithm: 'aes-256-cbc'
        };
        
        expect(() => {
          Symmetric.aesDecrypt(corruptedData, key);
        }).toThrow();
      });
    });

    describe('Integración AES', () => {
      test('debe manejar todos los tamaños de clave AES', () => {
        const keySizes = [128, 192, 256];
        
        keySizes.forEach(bits => {
          const key = Symmetric.generateAESKey(bits);
          const algorithm = `aes-${bits}-cbc`;
          
          const encrypted = Symmetric.aesEncrypt(testMessage, key, algorithm);
          const decrypted = Symmetric.aesDecrypt(encrypted, key, algorithm);
          
          expect(decrypted).toBe(testMessage);
        });
      });

      test('debe manejar diferentes codificaciones', () => {
        const key = Symmetric.generateAESKey(256);
        const encodings = ['hex', 'base64'];
        
        encodings.forEach(encoding => {
          const encrypted = Symmetric.aesEncrypt(testMessage, key, 'aes-256-cbc', encoding);
          const decrypted = Symmetric.aesDecrypt(encrypted, key, 'aes-256-cbc', encoding);
          
          expect(decrypted).toBe(testMessage);
        });
      });
    });
  });

  describe('DES', () => {
    describe('desEncrypt', () => {
      test('debe cifrar mensaje con DES', () => {
        const key = Symmetric.generateDESKey();
        const result = Symmetric.desEncrypt(testMessage, key);
        
        expect(result).toHaveProperty('encrypted');
        expect(result).toHaveProperty('iv');
        expect(result).toHaveProperty('algorithm');
        expect(result.algorithm).toBe('des-cbc');
      });

      test('debe usar codificación base64', () => {
        const key = Symmetric.generateDESKey();
        const result = Symmetric.desEncrypt(testMessage, key, 'base64');
        
        expect(result.algorithm).toBe('des-cbc');
        expect(typeof result.encrypted).toBe('string');
        expect(typeof result.iv).toBe('string');
      });

      test('debe manejar mensaje vacío', () => {
        const key = Symmetric.generateDESKey();
        const result = Symmetric.desEncrypt(emptyMessage, key);
        
        expect(result).toHaveProperty('encrypted');
        expect(result).toHaveProperty('iv');
        expect(result).toHaveProperty('algorithm');
      });

      test('debe generar IVs diferentes en cada cifrado', () => {
        const key = Symmetric.generateDESKey();
        const result1 = Symmetric.desEncrypt(testMessage, key);
        const result2 = Symmetric.desEncrypt(testMessage, key);
        
        expect(result1.iv).not.toBe(result2.iv);
        expect(result1.encrypted).not.toBe(result2.encrypted);
      });
    });

    describe('desDecrypt', () => {
      test('debe descifrar mensaje DES correctamente', () => {
        const key = Symmetric.generateDESKey();
        const encrypted = Symmetric.desEncrypt(testMessage, key);
        const decrypted = Symmetric.desDecrypt(encrypted, key);
        
        expect(decrypted).toBe(testMessage);
      });

      test('debe descifrar con codificación base64', () => {
        const key = Symmetric.generateDESKey();
        const encrypted = Symmetric.desEncrypt(testMessage, key, 'base64');
        const decrypted = Symmetric.desDecrypt(encrypted, key, 'base64');
        
        expect(decrypted).toBe(testMessage);
      });

      test('debe manejar mensaje vacío', () => {
        const key = Symmetric.generateDESKey();
        const encrypted = Symmetric.desEncrypt(emptyMessage, key);
        const decrypted = Symmetric.desDecrypt(encrypted, key);
        
        expect(decrypted).toBe(emptyMessage);
      });

      test('debe fallar con clave incorrecta', () => {
        const key1 = Symmetric.generateDESKey();
        const key2 = Symmetric.generateDESKey();
        const encrypted = Symmetric.desEncrypt(testMessage, key1);
        
        expect(() => {
          Symmetric.desDecrypt(encrypted, key2);
        }).toThrow();
      });
    });
  });

  describe('Triple DES', () => {
    describe('tripleDesEncrypt', () => {
      test('debe cifrar mensaje con Triple DES', () => {
        const key = Symmetric.generateTripleDESKey();
        const result = Symmetric.tripleDesEncrypt(testMessage, key);
        
        expect(result).toHaveProperty('encrypted');
        expect(result).toHaveProperty('iv');
        expect(result).toHaveProperty('algorithm');
        expect(result.algorithm).toBe('des-ede3-cbc');
      });

      test('debe usar codificación base64', () => {
        const key = Symmetric.generateTripleDESKey();
        const result = Symmetric.tripleDesEncrypt(testMessage, key, 'base64');
        
        expect(result.algorithm).toBe('des-ede3-cbc');
        expect(typeof result.encrypted).toBe('string');
        expect(typeof result.iv).toBe('string');
      });

      test('debe manejar mensaje vacío', () => {
        const key = Symmetric.generateTripleDESKey();
        const result = Symmetric.tripleDesEncrypt(emptyMessage, key);
        
        expect(result).toHaveProperty('encrypted');
        expect(result).toHaveProperty('iv');
        expect(result).toHaveProperty('algorithm');
      });
    });

    describe('tripleDesDecrypt', () => {
      test('debe descifrar mensaje Triple DES correctamente', () => {
        const key = Symmetric.generateTripleDESKey();
        const encrypted = Symmetric.tripleDesEncrypt(testMessage, key);
        const decrypted = Symmetric.tripleDesDecrypt(encrypted, key);
        
        expect(decrypted).toBe(testMessage);
      });

      test('debe descifrar con codificación base64', () => {
        const key = Symmetric.generateTripleDESKey();
        const encrypted = Symmetric.tripleDesEncrypt(testMessage, key, 'base64');
        const decrypted = Symmetric.tripleDesDecrypt(encrypted, key, 'base64');
        
        expect(decrypted).toBe(testMessage);
      });

      test('debe manejar mensaje vacío', () => {
        const key = Symmetric.generateTripleDESKey();
        const encrypted = Symmetric.tripleDesEncrypt(emptyMessage, key);
        const decrypted = Symmetric.tripleDesDecrypt(encrypted, key);
        
        expect(decrypted).toBe(emptyMessage);
      });
    });
  });

  describe('Generación de claves', () => {
    test('debe generar clave AES-128', () => {
      const key = Symmetric.generateAESKey(128);
      expect(typeof key).toBe('string');
      expect(key.length).toBe(32); // 16 bytes * 2 (hex)
    });

    test('debe generar clave AES-192', () => {
      const key = Symmetric.generateAESKey(192);
      expect(typeof key).toBe('string');
      expect(key.length).toBe(48); // 24 bytes * 2 (hex)
    });

    test('debe generar clave AES-256', () => {
      const key = Symmetric.generateAESKey(256);
      expect(typeof key).toBe('string');
      expect(key.length).toBe(64); // 32 bytes * 2 (hex)
    });

    test('debe generar clave DES', () => {
      const key = Symmetric.generateDESKey();
      expect(typeof key).toBe('string');
      expect(key.length).toBe(16); // 8 bytes * 2 (hex)
    });

    test('debe generar clave Triple DES', () => {
      const key = Symmetric.generateTripleDESKey();
      expect(typeof key).toBe('string');
      expect(key.length).toBe(48); // 24 bytes * 2 (hex)
    });

    test('debe generar claves diferentes en cada llamada', () => {
      const key1 = Symmetric.generateAESKey(256);
      const key2 = Symmetric.generateAESKey(256);
      expect(key1).not.toBe(key2);
    });
  });

  describe('getAvailableAlgorithms', () => {
    test('debe retornar array de algoritmos disponibles', () => {
      const algorithms = Symmetric.getAvailableAlgorithms();
      expect(Array.isArray(algorithms)).toBe(true);
      expect(algorithms.length).toBeGreaterThan(0);
      expect(algorithms).toContain('aes-128-cbc');
      expect(algorithms).toContain('aes-256-cbc');
      // DES ya no está soportado en Node.js moderno
    });
  });

  describe('Integración general', () => {
    test('debe manejar todos los algoritmos correctamente', () => {
      const algorithms = Symmetric.getAvailableAlgorithms();
      const testInput = 'Test message for all algorithms';
      
      algorithms.forEach(algorithm => {
        let key;
        if (algorithm.includes('aes-128')) {
          key = Symmetric.generateAESKey(128);
        } else if (algorithm.includes('aes-192')) {
          key = Symmetric.generateAESKey(192);
        } else if (algorithm.includes('aes-256')) {
          key = Symmetric.generateAESKey(256);
        } else if (algorithm === 'des-cbc') {
          key = Symmetric.generateDESKey();
        } else if (algorithm === 'des-ede3-cbc') {
          key = Symmetric.generateTripleDESKey();
        }

        if (algorithm.includes('aes')) {
          const encrypted = Symmetric.aesEncrypt(testInput, key, algorithm);
          const decrypted = Symmetric.aesDecrypt(encrypted, key, algorithm);
          expect(decrypted).toBe(testInput);
        } else if (algorithm === 'des-cbc') {
          const encrypted = Symmetric.desEncrypt(testInput, key);
          const decrypted = Symmetric.desDecrypt(encrypted, key);
          expect(decrypted).toBe(testInput);
        } else if (algorithm === 'des-ede3-cbc') {
          const encrypted = Symmetric.tripleDesEncrypt(testInput, key);
          const decrypted = Symmetric.tripleDesDecrypt(encrypted, key);
          expect(decrypted).toBe(testInput);
        }
      });
    });

    test('debe manejar diferentes tipos de mensajes', () => {
      const key = Symmetric.generateAESKey(256);
      const messages = [
        'Simple text',
        'Text with numbers: 12345',
        'Text with symbols: !@#$%^&*()',
        'Text with spaces and   tabs',
        'Text with newlines\nand\rreturns',
        'Text with unicode: ¡Hola! 你好! Привет! 🌍',
        emptyMessage,
        longMessage
      ];

      messages.forEach(message => {
        const encrypted = Symmetric.aesEncrypt(message, key);
        const decrypted = Symmetric.aesDecrypt(encrypted, key);
        expect(decrypted).toBe(message);
      });
    });
  });

  describe('Casos edge', () => {
    test('debe manejar caracteres especiales', () => {
      const specialMessage = '¡Hola! 你好! Привет! 🌍';
      const key = Symmetric.generateAESKey(256);
      
      const encrypted = Symmetric.aesEncrypt(specialMessage, key);
      const decrypted = Symmetric.aesDecrypt(encrypted, key);
      
      expect(decrypted).toBe(specialMessage);
    });

    test('debe manejar mensajes muy largos', () => {
      const veryLongMessage = 'A'.repeat(10000);
      const key = Symmetric.generateAESKey(256);
      
      const encrypted = Symmetric.aesEncrypt(veryLongMessage, key);
      const decrypted = Symmetric.aesDecrypt(encrypted, key);
      
      expect(decrypted).toBe(veryLongMessage);
    });

    test('debe manejar mensajes con bytes nulos', () => {
      const messageWithNulls = 'Hello\0World\0';
      const key = Symmetric.generateAESKey(256);
      
      const encrypted = Symmetric.aesEncrypt(messageWithNulls, key);
      const decrypted = Symmetric.aesDecrypt(encrypted, key);
      
      expect(decrypted).toBe(messageWithNulls);
    });
  });

  describe('Manejo de errores', () => {
    test('debe fallar con clave inválida', () => {
      expect(() => {
        Symmetric.aesEncrypt(testMessage, '');
      }).toThrow();
    });

    test('debe fallar con algoritmo inválido', () => {
      const key = Symmetric.generateAESKey(256);
      expect(() => {
        Symmetric.aesEncrypt(testMessage, key, 'invalid-algorithm');
      }).toThrow();
    });

    test('debe fallar al descifrar datos corruptos', () => {
      const key = Symmetric.generateAESKey(256);
      const invalidData = {
        encrypted: 'invalid',
        iv: 'invalid',
        algorithm: 'aes-256-cbc'
      };
      
      expect(() => {
        Symmetric.aesDecrypt(invalidData, key);
      }).toThrow();
    });
  });
});
