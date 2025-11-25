class CamadaEnlace:
    ignore_checksum = False

    def __init__(self, linhas_seriais):
        """
        Inicia uma camada de enlace com um ou mais enlaces, cada um conectado
        a uma linha serial distinta. O argumento linhas_seriais é um dicionário
        no formato {ip_outra_ponta: linha_serial}. O ip_outra_ponta é o IP do
        host ou roteador que se encontra na outra ponta do enlace, escrito como
        uma string no formato 'x.y.z.w'. A linha_serial é um objeto da classe
        PTY (vide camadafisica.py) ou de outra classe que implemente os métodos
        registrar_recebedor e enviar.
        """
        self.enlaces = {}
        self.callback = None
        # Constrói um Enlace para cada linha serial
        for ip_outra_ponta, linha_serial in linhas_seriais.items():
            enlace = Enlace(linha_serial)
            self.enlaces[ip_outra_ponta] = enlace
            enlace.registrar_recebedor(self._callback)

    def registrar_recebedor(self, callback):
        """
        Registra uma função para ser chamada quando dados vierem da camada de enlace
        """
        self.callback = callback

    def enviar(self, datagrama, next_hop):
        """
        Envia datagrama para next_hop, onde next_hop é um endereço IPv4
        fornecido como string (no formato x.y.z.w). A camada de enlace se
        responsabilizará por encontrar em qual enlace se encontra o next_hop.
        """
        # Encontra o Enlace capaz de alcançar next_hop e envia por ele
        self.enlaces[next_hop].enviar(datagrama)

    def _callback(self, datagrama):
        if self.callback:
            self.callback(datagrama)


class Enlace:
    def __init__(self, linha_serial):
        self.linha_serial = linha_serial
        self.linha_serial.registrar_recebedor(self.__raw_recv)
        self.buffer = b''

    def registrar_recebedor(self, callback):
        self.callback = callback

    def enviar(self, datagrama):
        # Passo 1 e 2: Delimitação de quadros e escape de sequências especiais
        quadro = b''
        for byte in datagrama:
            if byte == 0xC0:
                # Escape para 0xC0
                quadro += b'\xDB\xDC'
            elif byte == 0xDB:
                # Escape para 0xDB
                quadro += b'\xDB\xDD'
            else:
                quadro += bytes([byte])
        
        # Adiciona delimitadores 0xC0 no início e no fim
        quadro = b'\xC0' + quadro + b'\xC0'
        self.linha_serial.enviar(quadro)

    def __raw_recv(self, dados):
        # Passo 3, 4 e 5: Recepção, tratamento de escape e tratamento de erros
        try:
            self.buffer += dados
            
            while b'\xC0' in self.buffer:
                # Encontra o próximo delimitador
                posicao = self.buffer.index(b'\xC0')
                
                # Extrai o quadro até o delimitador
                quadro = self.buffer[:posicao]
                self.buffer = self.buffer[posicao + 1:]
                
                # Ignora quadros vazios (recomendação da RFC)
                if len(quadro) == 0:
                    continue
                
                # Processa sequências de escape
                datagrama = b''
                i = 0
                while i < len(quadro):
                    if quadro[i] == 0xDB and i + 1 < len(quadro):
                        if quadro[i + 1] == 0xDC:
                            # Sequência de escape para 0xC0
                            datagrama += b'\xC0'
                            i += 2
                        elif quadro[i + 1] == 0xDD:
                            # Sequência de escape para 0xDB
                            datagrama += b'\xDB'
                            i += 2
                        else:
                            # Byte 0xDB sem escape válido
                            datagrama += bytes([quadro[i]])
                            i += 1
                    else:
                        datagrama += bytes([quadro[i]])
                        i += 1
                
                # Chama o callback com o datagrama
                if self.callback:
                    self.callback(datagrama)
        except:
            # Passo 5: Limpa o buffer em caso de erro
            import traceback
            traceback.print_exc()
            self.buffer = b''
