/**
 * Utilidades para operaciones criptográficas
 */

const crypto = require('crypto');

class CryptoUtils {
  /**
   * Genera un salt aleatorio
   * @param {number} length - Longitud del salt
   * @returns {string} Salt en formato hexadecimal
   */
  static generateSalt(length = 16) {
    return crypto.randomBytes(length).toString('hex');
  }

  /**
   * Genera una clave aleatoria
   * @param {number} length - Longitud de la clave en bytes
   * @returns {string} Clave en formato hexadecimal
   */
  static generateKey(length = 32) {
    return crypto.randomBytes(length).toString('hex');
  }

  /**
   * Convierte string a Buffer
   * @param {string} input - String de entrada
   * @returns {Buffer} Buffer
   */
  static stringToBuffer(input) {
    if (Buffer.isBuffer(input)) {
      return input;
    }
    return Buffer.from(input, 'utf8');
  }

  /**
   * Convierte Buffer a string
   * @param {Buffer} buffer - Buffer de entrada
   * @returns {string} String
   */
  static bufferToString(buffer) {
    if (typeof buffer === 'string') {
      return buffer;
    }
    return buffer.toString('utf8');
  }

  /**
   * Aplica PKCS7 padding
   * @param {Buffer} data - Datos a rellenar
   * @param {number} blockSize - Tamaño del bloque
   * @returns {Buffer} Datos con padding
   */
  static pkcs7Pad(data, blockSize) {
    const padLength = blockSize - (data.length % blockSize);
    const padding = Buffer.alloc(padLength, padLength);
    return Buffer.concat([data, padding]);
  }

  /**
   * Remueve PKCS7 padding
   * @param {Buffer} data - Datos con padding
   * @returns {Buffer} Datos sin padding
   */
  static pkcs7Unpad(data) {
    if (data.length === 0) return data;
    const padLength = data[data.length - 1];
    if (padLength > data.length) return data;
    return data.slice(0, data.length - padLength);
  }

  /**
   * Convierte string a formato base64
   * @param {string} input - String de entrada
   * @returns {string} String en base64
   */
  static toBase64(input) {
    const buffer = this.stringToBuffer(input);
    return buffer.toString('base64');
  }

  /**
   * Convierte base64 a string
   * @param {string} base64 - String en base64
   * @returns {string} String original
   */
  static fromBase64(base64) {
    const buffer = Buffer.from(base64, 'base64');
    return this.bufferToString(buffer);
  }

  /**
   * Convierte string a formato hexadecimal
   * @param {string} input - String de entrada
   * @returns {string} String en hexadecimal
   */
  static toHex(input) {
    const buffer = this.stringToBuffer(input);
    return buffer.toString('hex');
  }

  /**
   * Convierte hexadecimal a string
   * @param {string} hex - String en hexadecimal
   * @returns {string} String original
   */
  static fromHex(hex) {
    const buffer = Buffer.from(hex, 'hex');
    return this.bufferToString(buffer);
  }

  /**
   * Valida que una clave tenga la longitud correcta
   * @param {string} key - Clave a validar
   * @param {number} expectedLength - Longitud esperada en bytes
   * @returns {boolean} True si la clave es válida
   */
  static validateKeyLength(key, expectedLength) {
    const keyBuffer = this.stringToBuffer(key);
    return keyBuffer.length === expectedLength;
  }

  /**
   * Genera un IV (Vector de Inicialización) aleatorio
   * @param {number} length - Longitud del IV en bytes
   * @returns {Buffer} IV aleatorio
   */
  static generateIV(length = 16) {
    return crypto.randomBytes(length);
  }
}

module.exports = CryptoUtils;
