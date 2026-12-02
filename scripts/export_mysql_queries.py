import re
from elasticsearch import Elasticsearch
import re
import numpy as np
import json
import datetime
from pandasticsearch import Select
import pandas as pd


import os
es = Elasticsearch(hosts=os.environ.get("ELASTICSEARCH_URL", "http://localhost:9200"))


def updateMysql(user):
    
    result1 = es.search(index="mysql_query",scroll= '1m',
        body={
            "sort" : [
                { "executed" : "desc" },
                "_score"
            ],
              "query": {
                "bool": {
                  "must": {
                    "match": {
                      "Sniffer_id": user
                    }
                  }
                    }
                  }
                },size=150
    )
    pandas_df = Select.from_dict(result1).to_pandas()
    print(pandas_df.to_csv())
    #mysql(result1,user)
if __name__ == "__main__":
  updateMysql('exis')
            