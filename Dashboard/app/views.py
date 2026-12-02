# -*- encoding: utf-8 -*-
"""
License: MIT
Copyright (c) 2019 - present AppSeed.us
"""
import keras 
from sklearn.feature_extraction.text import TfidfVectorizer
from keras.models import load_model

# Python modules
import os, logging 
import requests
from elasticsearch import Elasticsearch
import re
import time

# Flask modules
from flask               import render_template, request, url_for, redirect, send_from_directory
from flask_login         import login_user, logout_user, current_user, login_required
from werkzeug.exceptions import HTTPException, NotFound, abort

#Numpy and pandas 

import numpy as np
import pandas as pd
import json
import datetime
from pandasticsearch import Select


# App modules
from app        import app, lm, db, bc
from app.models import User
from app.forms  import LoginForm, RegisterForm

# provide login manager with load_user callback
@lm.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


es = Elasticsearch(hosts=os.environ.get("ELASTICSEARCH_URL", "http://localhost:9200"))

# Logout user
@app.route('/logout.html')
def logout():
    logout_user()
    return redirect(url_for('index'))

# Register a new user
@app.route('/register.html', methods=['GET', 'POST'])
def register():
    
    # declare the Registration Form
    form = RegisterForm(request.form)

    msg = None

    if request.method == 'GET': 

        return render_template('layouts/auth-default.html',
                                content=render_template( 'pages/register.html', form=form, msg=msg ) )
    # check if both http method is POST and form is valid on submit
    if form.validate_on_submit():
        # assign form data to variables
        username = request.form.get('username', '', type=str)
        password = request.form.get('password', '', type=str) 
        email    = request.form.get('email'   , '', type=str) 
        # filter User out of database through username
        user = User.query.filter_by(user=username).first()
        # filter User out of database through username
        user_by_email = User.query.filter_by(email=email).first()
        if user or user_by_email:
            msg = 'Error: User exists!'
        else:         
            pw_hash = bc.generate_password_hash(password).decode('utf-8')
            user = User(username, email, pw_hash, '' , '')
            user.save()
            msg = 'User created, please <a href="' + url_for('login') + '">login</a>'     
    else:
        msg = 'Input error'     
    return render_template('layouts/auth-default.html',
                            content=render_template( 'pages/register.html', form=form, msg=msg ) )

# Authenticate user
@app.route('/login.html', methods=['GET', 'POST'])
def login():
    # Declare the login form
    form = LoginForm(request.form)
    # Flask message injected into the page, in case of any errors
    msg = None
    # check if both http method is POST and form is valid on submit
    if form.validate_on_submit():
        # assign form data to variables
        username = request.form.get('username', '', type=str)
        password = request.form.get('password', '', type=str)
        # filter User out of database through username
        user = User.query.filter_by(user=username).first()
        if user:
            if bc.check_password_hash(user.password, password):
                dbms_available = get_dbms(username, '')
                user.dbms = ' '.join([str(elem) for elem in dbms_available])
                user.save()
                login_user(user)
                return redirect(url_for('index'))
            else:
                msg = "Wrong password. Please try again."
        else:
            msg = "Unkkown user"

    return render_template('layouts/auth-default.html',
                            content=render_template( 'pages/login.html', form=form, msg=msg ) )

def get_dbms(user,val):
    
    result = es.search(index="mongo_query",
        body={
              "query": {
                "bool": {
                  "must": {
                    "match": {
                      "Sniffer_id": user
                    }
                  }
                }
              }
            }
        )
    nombre_mongo=result['hits']['total']['value']
    result = es.search(index="mysql_query",scroll='10m',
        body={
              "query": {
                "bool": {
                  "must": {
                    "match": {
                      "Sniffer_id": user
                    }
                  }
                }
              }
            }
        )
    nombre_mysql=result['hits']['total']['value']
    result = es.search(index="oracle_audit",
        body={
              "query": {
                "bool": {
                  "must": {
                    "match": {
                      "Sniffer_id": user
                    }
                  }
                }
              }
            }
        )
    nombre_oracle=result['hits']['total']['value']
    dbms_available= []
    if val=='nombre':
        nombre_oracle=result['hits']['total']['value']
        if nombre_oracle>0:
            dbms_available.append({"Oracle" : nombre_oracle})
        if nombre_mysql>0:
            dbms_available.append({"Mysql" : nombre_mysql})
        if nombre_mongo>0:
            dbms_available.append({"MongoDB" : nombre_mongo})
    elif val=="max":
        max_val=0
        max_db=''
        for i in range(0,2):
            if max_val < nombre_mysql:
                max_val=nombre_mysql
                max_db='Mysql'
            elif max_val< nombre_mongo:
                max_val= nombre_mongo
                max_db='MongoDB'
            elif max_val< nombre_oracle:
                max_val=nombre_oracle
                max_db='Oracle'
        dbms_available.append(max_val)
        dbms_available.append(max_db)
    else:
        nombre_oracle=result['hits']['total']['value']
        if nombre_oracle>0:
            dbms_available.append("Oracle")
        if nombre_mysql>0:
            dbms_available.append("Mysql")
        if nombre_mongo>0:
            dbms_available.append("MongoDB")
    return dbms_available
# App main route + generic routing

def get_from_elastic(selected,timevar,number):
    return es.search(index=selected,scroll= '1m',
        body={
            "sort" : [
                { timevar : "desc" },
                "_score"
            ],
              "query": {
                "bool": {
                  "must": {
                    "match": {
                      "Sniffer_id": current_user.user
                    }
                  }
                }
              }
            },size=number
    )

def es_to_pandas(type, result):
    if type=="MongoDB":
        for a in result['hits']['hits']:
            if a['_source'].get('Time') is not  None:
                a['_source']['Time']=datetime.datetime.fromtimestamp(float(a['_source']['Time']))
    elif filter== "Oracle":
        for a in result['hits']['hits']:
            mills= float(a['_source']['TIME'])
            dt2 = datetime.datetime.fromtimestamp(int(float(mills)))
            a['_source']['TIME']=dt2
    else :
        for a in result['hits']['hits']:
            a['_source']['executed']=datetime.datetime.fromtimestamp(int(float(a['_source']['executed'])))
    return  Select.from_dict(result).to_pandas()

def check_injection(result):
    SQL_OPERATORS = re.compile('SELECT|UPDATE|INSERT|DELETE|CREATE|DROP|GRANT', re.IGNORECASE)
    for a in result['hits']['hits']:
        match = re.search(SQL_OPERATORS, a['_source']['Query'])
        if match:
            a['_source']['Type']=match.group().upper()
        else:
            a['_source']['Type']= ''
    return result


@app.route('/insights', methods=['GET'])
@app.route('/', methods=['GET'])
def index():
    noalert=0
    if not current_user.is_authenticated:
        return redirect(url_for('login'))
    content = None
    if request.args.get('param') is None:
        dbms_available = get_dbms(current_user.user,"max")
        filter = dbms_available[1]
    else:
        filter= request.args.get('param')
    if filter=='MongoDB':
        selected= 'mongo_query'
        timevar="Time"
    elif filter=="Oracle":
        selected= 'oracle_audit'
        timevar="TIME"
    elif filter=="Mysql":
        selected= 'mysql_query'
        timevar="executed"
    try:
        dbms_available = current_user.dbms.split(' ')
        dbms_available_number = get_dbms(current_user.user,"nombre")
        if filter == "MongoDB":
            result = get_from_elastic(selected,timevar,100)
            pandas_df = es_to_pandas(filter,result)
            perc=pandas_df.Action.value_counts(normalize=True).to_dict()
            result=result['hits']['hits']
        elif filter== "Oracle":
            result = get_from_elastic(selected,timevar,10)
            pandas_df = es_to_pandas(filter,result)
            perc=pandas_df.ACTION.value_counts(normalize=True).to_dict()
        elif filter=="Mysql":
            result = get_from_elastic(selected,timevar,650)
            result = check_injection(result)
            result_alert = get_from_elastic("mysql_alert",timevar,100)
            if (result_alert['hits']['total']['value'] == 0):
                pandas_df = Select.from_dict(result).to_pandas()
                perc=pandas_df.Type.value_counts(normalize=True).to_dict()
            else:
                pandas_df = es_to_pandas(filter,result_alert)
                perc=pandas_df.Message.value_counts(normalize=True).to_dict()
            result=json.loads(api_mysql_attack_ml(result).to_json(orient='index'))
            for a in result:
                result[a]['executed']=datetime.datetime.fromtimestamp(int(float(result[a]['executed'])))
        return render_template('layouts/default.html', content=render_template('page/insights.html',data=result,perc=perc,dbms_available=dbms_available,selected=filter, dbms_available_number=dbms_available_number))
    except:
        return render_template('layouts/default.html',content=render_template('pages/agent.html', msg="You need to download the Sniffing Agent"))


#THreats


@app.route('/threats', methods=['GET'])
def mongo_threats():
    if not current_user.is_authenticated:
        return redirect(url_for('login'))
    content = None
    if request.args.get('param') is not None:
        filter= request.args.get('param')
        if filter=='Authorized':
            filter= 'Successfully'
    else:
        filter= ''
    if request.args.get('dbms') is None:
        dbms_available = current_user.dbms.split(" ")
        filter_dbms = dbms_available[0]
    else:
        filter_dbms= request.args.get('dbms')
    if filter_dbms=='MongoDB':
        selected= 'mongo_alerts'
        timevar="Time"
    elif filter_dbms=="Oracle":
        selected= 'oracle_audit'
        timevar="TIME"
    elif filter_dbms=="Mysql":
        selected= 'mysql_alert'
        timevar="executed"
    try:
        dbms_available = current_user.dbms.split(" ")
        if filter_dbms=="Mysql":
            result=get_from_elastic("mysql_alert",timevar,100)
            for a in result['hits']['hits']:
                a['_source']['executed']=datetime.datetime.fromtimestamp(int(float(a['_source']['executed'])))
                if(a['_source'].get('Query')== None or a['_source'].get('Query')== '' ):
                    a['_source']["Query"]= 'EMPTY'
        else:
            result = es.search(index="mongo_alerts", 
            body={
                "sort" : [
                    
                    { "Time" : "desc" },
                    "_score"
                ],
                  "query": {
                    "bool": {
                      "must": {
                        "match": {
                          "Sniffer_id": current_user.user
                        }
                      },
                      "filter": { "match": {"Action": filter}}
                    }
                  }
                },size=200
            )
            for a in result['hits']['hits']:
                mills= float(a['_source']['Time'])
                dt2 = datetime.datetime.fromtimestamp(mills)
                a['_source']['Time']=dt2
        
        dbms_available_number = get_dbms(current_user.user,"nombre")
        if (not dbms_available_number):
            return render_template('layouts/default.html',content=render_template('pages/agent.html', msg="You need to download the Sniffing Agent"))
        return render_template('layouts/default.html', content=render_template('page/threats.html',selected=filter_dbms,data=result['hits']['hits'],type=filter,dbms_available_number=dbms_available_number,dbms_available=dbms_available))
    except:
        return render_template('layouts/auth-default.html',content=render_template('pages/404.html'))


# MongoDB Number of queries by day

@app.route('/api/v1/mongo/query_by_day', methods=['GET'])
def api_mongo_query_by_day():
    if not current_user.is_authenticated:
        return redirect(url_for('login'))
    content = None
    if request.args.get('param') is None:
        dbms_available = current_user.dbms.split(" ")
        filter = dbms_available[0]
    else:
        filter= request.args.get('param')
    if filter=='MongoDB':
        selected= 'query_graph_mongodb'
        timevar="Time"
    elif filter=="Oracle":
        selected= 'oracle_audit'
        timevar="TIME"
    elif filter=="Mysql":
        selected= 'query_graph_mysql'

    result = es.search(index=selected,scroll= '1m',
        body={
              "query": {
                "bool": {
                  "must": {
                    "match": {
                      "Sniffer_id": current_user.user
                    }
                  }
                }
              }
            },size=10000
    )
    pandas_df=  Select.from_dict(result).to_pandas()
    if filter == "MongoDB":
        for a in result['hits']['hits']:
            a['_source']['timestamp']=datetime.datetime.fromtimestamp(int(float(a['_source']['timestamp'])))
        pandas_df=  Select.from_dict(result).to_pandas()
        pandas_df['timestamp'] = pandas_df['timestamp'].apply(lambda x: "%s" % (x.strftime("%m-%d-%Y %H:%M")))
        pandas_df=pandas_df.drop(columns=['Sniffer_id', '_type', '_id', '_index', '_score'])
        chart=pandas_df
    elif filter== "Oracle":
        pandas_df=pandas_df.drop(columns=['Sniffer_id', '_type', '_id', '_index', '_score'])
        chart=pandas_df
    elif filter=="Mysql":
        for a in result['hits']['hits']:
            a['_source']['timestamp']=datetime.datetime.fromtimestamp(int(float(a['_source']['timestamp'])))
        pandas_df=  Select.from_dict(result).to_pandas()
        pandas_df['timestamp'] = pandas_df['timestamp'].apply(lambda x: "%s" % (x.strftime("%m-%d-%Y %H:%M")))
        pandas_df=pandas_df.drop(columns=['Sniffer_id', '_type', '_id', '_index', '_score'])
        chart=pandas_df
    return chart.to_dict("index")


#country
@app.route('/api/v1/mongo/country', methods=['GET'])
def api_mongo_country():
    if not current_user.is_authenticated:
        return redirect(url_for('login'))
    try:
        result = es.search(index="mongo_alerts",body={
            "sort" : [
            { "Time" : "desc" },"_score"],
                  "query": {
                    "bool": {
                      "must": {
                        "match": {
                          "Sniffer_id": current_user.user
                        }
                      }
                    }
                  }
                },size=10000
            )
        country={}
        pandas_df=es_to_pandas("MongoDB",result) 
        list_of_ips= pandas_df.country_code.value_counts().to_dict()
        alphabet =  {k.lower(): v for k, v in list_of_ips.items()}
        return alphabet
    except:
        return render_template('layouts/auth-default.html',content=render_template('pages/404.html'))

def api_mysql_attack_ml(result):
    df = Select.from_dict(result).to_pandas()
    vectorizer = TfidfVectorizer( min_df=2, max_df=0.7, max_features=50)
    posts = vectorizer.fit_transform(df['Query']).toarray()
    transformed_posts=pd.DataFrame(posts)
    df=pd.concat([df,transformed_posts],axis=1)
    X=df[df.columns[9:]]
    col = list(df.columns)[9:]
    df=df.drop(col, axis=1)
    model = keras.models.load_model('Dashboard/model.h5')
    predictions = model.predict(X)
    predictions = predictions.astype(float)
    df['prediction']= predictions
    return df



        
@app.route('/api/v1/mysql/attack', methods=['GET'])
def api_mysql_attack():
    if not current_user.is_authenticated:
        return redirect(url_for('login'))
    content = None
    try:
        result = es.search(index="mysql_query",body={
            "sort" : [
            { "executed" : "desc" },"_score"],
            "_source": {
            "includes": [ "type" ]},
                  "query": {
                    "bool": {
                      "must": {
                        "match": {
                          "Sniffer_id": current_user.user
                        }
                      }
                    }
                  }
                },size=15000
            )
        pandas_df = Select.from_dict(result).to_pandas()
        chart = pandas_df.groupby(['type']).size()
        return chart.to_dict()
    except:
        return render_template('layouts/auth-default.html',content=render_template('pages/404.html'))

@app.route('/api/v1/mysql/query', methods=['GET'])
def api_mysql_query():
    if not current_user.is_authenticated:
        return redirect(url_for('login'))
    content = None
    try:
        result = es.search(index="mysql_query",body={
            "sort" : [
            { "executed" : "desc" },"_score"],
                  "query": {
                    "bool": {
                      "must": {
                        "match": {
                          "Sniffer_id": current_user.user
                        }
                      }
                    }
                  }
                },size=1000
            )
        for a in result['hits']['hits']:
            a['_source']['executed']=datetime.datetime.fromtimestamp(int(float(a['_source']['executed'])))    
        return result
    except:
        return render_template('layouts/auth-default.html',content=render_template('pages/404.html'))

#API check user
@app.route('/api/v1/sniffer/login', methods=[ 'POST'])
def api_sniffer_login():
    if request.method == "POST":
        if request.data:
            # assign form data to variables
            req=request.get_json()
            # filter User out of database through username
            user = User.query.filter_by(user=req['username']).first()
            if user:
                return {"Status": "ok"}
            else:
                return {"Status": "Unknown"}


#all other pages with html

@app.route('/invoices', methods=['GET'])
def invoices():
    if not current_user.is_authenticated:
        return redirect(url_for('login'))
    content = None
    try:
        return render_template('layouts/default.html', content=render_template('pages/tables.html'))
    except:
        return render_template('layouts/auth-default.html',
                                content=render_template( 'pages/404.html' ) )

@app.route('/profile', methods=['GET'])
def profile():
    if not current_user.is_authenticated:
        return redirect(url_for('login'))
    content = None
    try:
        return render_template('layouts/default.html', content=render_template('pages/profile.html'))
    except:
        return render_template('layouts/auth-default.html',
                                content=render_template( 'pages/404.html' ) )
@app.route('/agent', methods=['GET'])
def agent():
    if not current_user.is_authenticated:
        return redirect(url_for('login'))
    content = None
    try:
        return render_template('layouts/default.html', content=render_template('pages/agent.html'))
    except:
        return render_template('layouts/auth-default.html',
                                content=render_template( 'pages/404.html' ) )
# App main route + generic routing
# Return sitemap 
@app.route('/sitemap.xml')
def sitemap():
    return send_from_directory(os.path.join(app.root_path, 'static'), 'sitemap.xml')