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

def mysql(result,user):
    for a in result['hits']['hits']:
        a['_source']['executed']=datetime.datetime.fromtimestamp(int(float(a['_source']['executed'])))
    #result = check_injection(result)
    pandas_df = Select.from_dict(result).to_pandas()
    idx = pd.date_range(pandas_df['executed'].min().strftime("%m-%d-%Y %H"), pandas_df['executed'].max().strftime("%m-%d-%Y %H"),freq="60min")
    pandas_df['executed'] = pandas_df['executed'].apply(lambda x: "%s" % (x.strftime("%m-%d-%Y %H")))
    chart = pandas_df.groupby(['executed']).size()
    chart.index = pd.DatetimeIndex(chart.index)
    chart = chart.reindex(idx, fill_value=0)
    chart.index= chart.index.strftime('%s')
    json= chart.to_dict()
    for key in json:
        syscall={"Sniffer_id": user , "timestamp": key, "number":  json[key]}
        res = es.index(index="query_graph_mysql", body=syscall)


 
def updateMysql(user):
    result = es.search(index="query_graph_mysql",scroll= '1m',
    body={
        "sort" : [
            { "timestamp" : "desc" },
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
        },size=1
)
    
    print(result['hits']['total']['value'])
    if(result['hits']['total']['value']==0):
        time=0
    else:
        for a in result['hits']['hits']:
            time=a['_source']['timestamp']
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
                  },"filter" : [
                        { "range" : { "executed" : { "gte" : time}}}
                        ]
                    }
                  }
                },size=100000
    )
    mysql(result1,user)
if __name__ == "__main__":
    result = es.search(index="mysql_query",scroll= '1m',
    body={
        "sort" : [
            { "executed" : "desc" },
            "_score"
        ],
        },size=10000
    )
    pandas_df = Select.from_dict(result).to_pandas()
    chart = pandas_df.groupby(['Sniffer_id']).size()
    dicta= chart.to_dict()
    for key in dicta:
        updateMysql(key)
            