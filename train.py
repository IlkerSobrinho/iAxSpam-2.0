"""Treina o modelo e imprime as métricas de validação cruzada: python train.py"""
import json

from iaxspam.model import train

if __name__ == "__main__":
    print(json.dumps(train(), indent=2, ensure_ascii=False))
