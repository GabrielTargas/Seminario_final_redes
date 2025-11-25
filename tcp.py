import asyncio
from tcputils import *
import random
import time

class Servidor:
    def __init__(self, rede, porta):
        self.rede = rede
        self.porta = porta
        self.conexoes = {}
        self.callback = None
        self.rede.registrar_recebedor(self._rdt_rcv)

    def registrar_monitor_de_conexoes_aceitas(self, callback):
        """
        Usado pela camada de aplicação para registrar uma função para ser chamada
        sempre que uma nova conexão for aceita
        """
        self.callback = callback

    def _rdt_rcv(self, src_addr, dst_addr, segment):
        src_port, dst_port, seq_no, ack_no, \
            flags, window_size, checksum, urg_ptr = read_header(segment)

        if dst_port != self.porta:
            return
        if not self.rede.ignore_checksum and calc_checksum(segment, src_addr, dst_addr) != 0:
            print('descartando segmento com checksum incorreto')
            return

        payload = segment[4*(flags>>12):]
        id_conexao = (src_addr, src_port, dst_addr, dst_port)

        if (flags & FLAGS_SYN) == FLAGS_SYN:
            conexao = self.conexoes[id_conexao] = Conexao(self, id_conexao, seq_no)
            if self.callback:
                self.callback(conexao)
        elif id_conexao in self.conexoes:
            self.conexoes[id_conexao]._rdt_rcv(seq_no, ack_no, flags, payload)
        else:
            print('%s:%d -> %s:%d (pacote associado a conexão desconhecida)' %
                  (src_addr, src_port, dst_addr, dst_port))


class Conexao:
    def __init__(self, servidor, id_conexao, seq_no):
        self.servidor = servidor
        self.id_conexao = id_conexao
        self.callback = None
        
        src_addr, src_port, dst_addr, dst_port = id_conexao
        
        # Estado de conexão
        self.fechada = False
        
        # Números de sequência
        self.seq_no_to_send = random.randint(0, 0xFFFFFFFF)
        self.seq_no_to_receive = seq_no + 1
        
        # Controle de janela
        self.cwnd = MSS
        
        # RTT
        self.timeout_interval = 1.0
        self.estimated_rtt = None
        self.dev_rtt = None
        self.alpha = 0.125
        self.beta = 0.25
        
        # Dados pendentes e não confirmados
        self.dados_pendentes = b''
        self.unacked_segments = []  # [(seq_no, payload, send_time, retransmitted)]
        
        # Timer
        self.timer = None
        
        # Handshake SYN+ACK
        header = make_header(dst_port, src_port, self.seq_no_to_send, self.seq_no_to_receive, FLAGS_SYN | FLAGS_ACK)
        header = fix_checksum(header, dst_addr, src_addr)
        self.servidor.rede.enviar(header, src_addr)
        self.seq_no_to_send += 1

    def handle_timer(self):
        # Reduzir janela pela metade (AIMD)
        self.cwnd = max(MSS, self.cwnd // 2)
        
        if self.unacked_segments:
            src_addr, src_port, dst_addr, dst_port = self.id_conexao
            
            # Retransmitir primeiro segmento não confirmado
            seq_no, payload, send_time, retransmitted = self.unacked_segments[0]
            
            # Marcar como retransmitido
            self.unacked_segments[0] = (seq_no, payload, time.time(), True)
            
            # Reenviar segmento
            header = make_header(dst_port, src_port, seq_no, self.seq_no_to_receive, FLAGS_ACK)
            segmento = fix_checksum(header + payload, dst_addr, src_addr)
            self.servidor.rede.enviar(segmento, src_addr)
            
            # Reiniciar timer
            self.timer = asyncio.get_event_loop().call_later(self.timeout_interval, self.handle_timer)

    def update_rtt(self, sample_rtt):
        if self.estimated_rtt is None:
            self.estimated_rtt = sample_rtt
            self.dev_rtt = sample_rtt / 2
        else:
            self.estimated_rtt = (1 - self.alpha) * self.estimated_rtt + self.alpha * sample_rtt
            self.dev_rtt = (1 - self.beta) * self.dev_rtt + self.beta * abs(sample_rtt - self.estimated_rtt)
        
        self.timeout_interval = self.estimated_rtt + 4 * self.dev_rtt

    def _rdt_rcv(self, seq_no, ack_no, flags, payload):
        src_addr, src_port, dst_addr, dst_port = self.id_conexao
        
        # Ignorar dados se conexão foi fechada
        if self.fechada and len(payload) > 0:
            return

        # Tratar FIN
        if (flags & FLAGS_FIN) == FLAGS_FIN:
            self.fechada = True
            self.seq_no_to_receive = seq_no + 1
            
            # Enviar ACK de confirmação
            header = make_header(dst_port, src_port, self.seq_no_to_send, self.seq_no_to_receive, FLAGS_ACK)
            segmento = fix_checksum(header, dst_addr, src_addr)
            self.servidor.rede.enviar(segmento, src_addr)
            
            # Sinalizar fechamento para aplicação
            if self.callback:
                self.callback(self, b'')
            return

        # Tratar ACK
        if (flags & FLAGS_ACK) == FLAGS_ACK and self.unacked_segments:
            receive_time = time.time()
            
            # Calcular RTT para segmentos não retransmitidos
            for i, (seg_seq, seg_payload, send_time, retransmitted) in enumerate(self.unacked_segments):
                if seg_seq + len(seg_payload) == ack_no and not retransmitted:
                    sample_rtt = receive_time - send_time
                    self.update_rtt(sample_rtt)
                    break
            
            # Remover segmentos confirmados (ACK cumulativo)
            self.unacked_segments = [seg for seg in self.unacked_segments if seg[0] + len(seg[1]) > ack_no]
            
            # Gerenciar timer
            if self.unacked_segments:
                if self.timer:
                    self.timer.cancel()
                self.timer = asyncio.get_event_loop().call_later(self.timeout_interval, self.handle_timer)
            else:
                if self.timer:
                    self.timer.cancel()
                    self.timer = None
                # Aumentar janela quando todos os segmentos são ACKed
                self.cwnd += MSS
            
            # Tentar enviar dados pendentes
            if self.dados_pendentes:
                self._enviar_dados_pendentes()

        # Tratar dados recebidos
        if seq_no == self.seq_no_to_receive and len(payload) > 0:
            self.seq_no_to_receive += len(payload)
            
            # Passar dados para aplicação
            if self.callback:
                self.callback(self, payload)
            
            # Enviar ACK
            header = make_header(dst_port, src_port, self.seq_no_to_send, self.seq_no_to_receive, FLAGS_ACK)
            segmento = fix_checksum(header, dst_addr, src_addr)
            self.servidor.rede.enviar(segmento, src_addr)

    def _enviar_dados_pendentes(self):
        src_addr, src_port, dst_addr, dst_port = self.id_conexao
        
        while self.dados_pendentes and len(self.unacked_segments) < (self.cwnd // MSS):
            payload = self.dados_pendentes[:MSS]
            self.dados_pendentes = self.dados_pendentes[MSS:]
            
            # Enviar segmento
            header = make_header(dst_port, src_port, self.seq_no_to_send, self.seq_no_to_receive, FLAGS_ACK)
            segmento = fix_checksum(header + payload, dst_addr, src_addr)
            send_time = time.time()
            self.servidor.rede.enviar(segmento, src_addr)
            
            # Armazenar para retransmissão
            self.unacked_segments.append((self.seq_no_to_send, payload, send_time, False))
            self.seq_no_to_send += len(payload)
            
            # Iniciar timer se é o primeiro segmento
            if len(self.unacked_segments) == 1:
                self.timer = asyncio.get_event_loop().call_later(self.timeout_interval, self.handle_timer)

    def registrar_recebedor(self, callback):
        """
        Usado pela camada de aplicação para registrar uma função para ser chamada
        sempre que dados forem corretamente recebidos
        """
        self.callback = callback

    def enviar(self, dados):
        """
        Usado pela camada de aplicação para enviar dados
        """
        if not dados:
            return
            
        self.dados_pendentes += dados
        self._enviar_dados_pendentes()

    def fechar(self):
        """
        Usado pela camada de aplicação para fechar a conexão
        """
        src_addr, src_port, dst_addr, dst_port = self.id_conexao
        
        header = make_header(dst_port, src_port, self.seq_no_to_send, self.seq_no_to_receive, FLAGS_FIN | FLAGS_ACK)
        header = fix_checksum(header, dst_addr, src_addr)
        self.servidor.rede.enviar(header, src_addr)
        self.seq_no_to_send += 1