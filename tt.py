from elasticsearch import Elasticsearch
import subprocess
import glob
import json
import threading
import requests
import time
from linux_metrics import cpu_stat


import os
es = Elasticsearch(hosts=os.environ.get("ELASTICSEARCH_URL", "http://localhost:9200"))
es_mapping = {
    "settings" : {
    "number_of_replicas": 1
    },
    'mappings': {
            'properties': {
               'Sniffer_id': {'type': 'text'},
               'number':  {'type': 'integer'},
               'timestamp': {'type': 'date'},
            }
    }
}
es.indices.create(index = 'query_graph_mongodb', body = es_mapping)